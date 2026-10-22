import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bolamatrix.config import ConfigError, Role, ScanConfig, load_config, validate_base_url
from bolamatrix.scanner import Probe, build_plan, plan_to_dict, substitute_path
from bolamatrix.similarity import is_generic_page, response_similarity
from bolamatrix.spec import SpecError, list_operations, load_spec

SPEC_PATH = ROOT / "fixtures" / "shop-openapi.json"
ROLES_PATH = ROOT / "fixtures" / "roles.json"


class SpecTests(unittest.TestCase):
    def test_fixture_operations_and_refs(self):
        operations = list_operations(load_spec(SPEC_PATH))
        self.assertEqual([op.operation_id for op in operations], ["getCart", "health", "getOrder", "deleteOrder", "addOrderItem"])
        by_id = {op.operation_id: op for op in operations}
        self.assertEqual(by_id["getOrder"].path_params, ("orderId",))
        self.assertTrue(by_id["getOrder"].secured)
        self.assertEqual(by_id["getCart"].path_params, ("cartId",))
        self.assertEqual(by_id["addOrderItem"].path_params, ("orderId",))
        self.assertFalse(by_id["health"].secured)
        self.assertEqual(by_id["health"].path_params, ())
        self.assertEqual(by_id["getOrder"].servers, ("http://127.0.0.1:8080",))
        self.assertEqual(by_id["getOrder"].to_dict()["method"], "get")

    def test_spec_errors(self):
        with self.assertRaises(SpecError):
            load_spec({"openapi": "2.0", "paths": {}})
        with self.assertRaises(SpecError):
            load_spec({"openapi": "3.0.0", "paths": []})
        with self.assertRaises(SpecError):
            load_spec({"openapi": "3.0.0", "paths": {"no-slash": {"get": {}}}})
        with self.assertRaises(SpecError):
            list_operations({"openapi": "3.0.0", "paths": {"/x/{id}": {"get": {"parameters": [{"$ref": "#/components/parameters/Missing"}]}}}})
        with self.assertRaises(SpecError):
            list_operations({"openapi": "3.0.0", "paths": {"/x": {"get": {"security": "bearer"}}}})

    def test_operation_defaults_and_optional_security(self):
        spec = {
            "openapi": "3.1.0",
            "paths": {"/reports/{year}": {"get": {"operationId": "getReport", "parameters": [{"name": "year", "in": "path", "required": True}], "security": [{}]}}},
        }
        operations = list_operations(spec)
        self.assertEqual(operations[0].secured, False)
        self.assertEqual(operations[0].path_params, ("year",))
        spec["paths"]["/reports/{year}"]["get"]["security"] = [{"apiKey": []}]
        self.assertTrue(list_operations(spec)[0].secured)
        generated = list_operations({"openapi": "3.0.0", "paths": {"/a-b/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True}]}}}})[0]
        self.assertEqual(generated.operation_id, "get_a_b_id")


class ConfigTests(unittest.TestCase):
    def test_fixture_config(self):
        config = load_config(ROLES_PATH)
        self.assertEqual(config.role_names(), ("alice", "bob"))
        self.assertTrue(config.anonymous)
        self.assertEqual(config.timeout, 3.0)
        self.assertIsNone(config.base_url)
        alice = config.role("alice")
        self.assertEqual(alice.headers_dict(), {"Authorization": "Bearer alice-token"})
        self.assertEqual(alice.owns_param("orderId"), ("1001",))
        self.assertEqual(config.values_for("orderId"), ("1001", "2002"))
        self.assertEqual(config.owners_of("cartId", "cart-b"), ("bob",))
        with self.assertRaises(ConfigError):
            config.role("mallory")

    def test_config_validation(self):
        base = {"roles": {"alice": {"headers": {"Authorization": "Bearer a"}, "owns": {"id": [1, "1", "2"]}}}}
        config = load_config(base)
        self.assertEqual(config.role("alice").owns_param("id"), ("1", "2"))
        bad_configs = [
            [],
            {},
            {"roles": {}},
            {"roles": {"bad name": {}}},
            {"roles": {"alice": {"headers": {"Host": "evil"}}}},
            {"roles": {"alice": {"headers": {"Authorization": "a\nb"}}}},
            {"roles": {"alice": {"owns": {"id": "1"}}}},
            {"roles": {"alice": {"owns": {"id": [True]}}}},
            {"roles": {"alice": {}}, "anonymous": "yes"},
            {"roles": {"alice": {}}, "timeout": 0.01},
            {"roles": {"alice": {}}, "timeout": True},
            {"roles": {"alice": {}}, "base_url": "ftp://example.test"},
            {"roles": {"alice": {}}, "base_url": "https://example.test/api?x=1"},
        ]
        for bad in bad_configs:
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    load_config(bad)
        with self.assertRaises(ConfigError):
            load_config(ROOT / "fixtures" / "missing-roles.json")
        self.assertEqual(validate_base_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")


class SimilarityTests(unittest.TestCase):
    def test_json_and_text_similarity(self):
        body = json.dumps({"id": 1001, "owner": "alice", "items": ["widget", "gizmo"]})
        reordered = json.dumps({"items": ["widget", "gizmo"], "owner": "alice", "id": 1001})
        other = json.dumps({"id": 2002, "owner": "bob", "items": ["spool"]})
        self.assertEqual(response_similarity(body, "application/json", reordered, "application/json"), 1.0)
        self.assertEqual(response_similarity(body, "application/json", body, "application/json"), 1.0)
        self.assertLess(response_similarity(body, "application/json", other, "application/json"), 0.5)
        self.assertEqual(response_similarity("", "application/json", "", "application/json"), 1.0)
        self.assertEqual(response_similarity("<h1>Hello world</h1>", "text/html", "<h1>Hello world</h1>", "text/html"), 1.0)
        self.assertEqual(response_similarity("alpha beta", "text/plain", "gamma delta", "text/plain"), 0.0)
        self.assertTrue(0.0 <= response_similarity('{"error":"forbidden"}', "application/json", body, "application/json") < 0.75)
        with self.assertRaises(TypeError):
            response_similarity(None, "text/plain", 5, "text/plain") if False else None

    def test_generic_page_detection(self):
        self.assertTrue(is_generic_page("<html><body><form>Sign in</form></body></html>", "text/html"))
        self.assertTrue(is_generic_page('{"error": "unauthorized"}', "application/json"))
        self.assertFalse(is_generic_page('{"id": 1001, "owner": "alice"}', "application/json"))
        self.assertFalse(is_generic_page("<html><body>Order 1001</body></html>", "text/html"))


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.operations = list_operations(load_spec(SPEC_PATH))
        self.config = load_config(ROLES_PATH)

    def test_safe_plan_contains_only_reads(self):
        probes = build_plan(self.operations, self.config, include_writes=False)
        self.assertEqual(len(probes), 8)
        self.assertEqual([probe.probe_id for probe in probes], [f"p{i:03d}" for i in range(1, 9)])
        self.assertTrue(all(probe.method == "get" for probe in probes))
        self.assertNotIn("health", {probe.operation_id for probe in probes})
        orders = [probe for probe in probes if probe.operation_id == "getOrder"]
        self.assertEqual([(p.actor, p.path, p.owner) for p in orders], [
            ("bob", "/orders/1001", "alice"),
            ("anonymous", "/orders/1001", "alice"),
            ("alice", "/orders/2002", "bob"),
            ("anonymous", "/orders/2002", "bob"),
        ])
        carts = [probe for probe in probes if probe.operation_id == "getCart"]
        self.assertEqual([(p.actor, p.path, p.owner) for p in carts], [
            ("bob", "/carts/cart-a", "alice"),
            ("anonymous", "/carts/cart-a", "alice"),
            ("alice", "/carts/cart-b", "bob"),
            ("anonymous", "/carts/cart-b", "bob"),
        ])
        serialized = json.dumps([probe.to_dict() for probe in probes])
        self.assertNotIn("alice-token", serialized)
        self.assertNotIn("bob-token", serialized)
        self.assertNotIn("Authorization", serialized)

    def test_write_plan_and_helper_outputs(self):
        probes = build_plan(self.operations, self.config, include_writes=True)
        self.assertEqual(len(probes), 16)
        self.assertEqual(sum(1 for probe in probes if probe.method == "delete"), 4)
        self.assertEqual(sum(1 for probe in probes if probe.method == "post"), 4)
        payload = plan_to_dict(probes, True, "shop.json")
        self.assertEqual(payload["count"], 16)
        self.assertEqual(payload["spec"], "shop.json")
        self.assertEqual(substitute_path("/orders/{orderId}/items", {"orderId": "a/b c"}), "/orders/a%2Fb%20c/items")
        with self.assertRaises(ConfigError):
            substitute_path("/orders/{orderId}", {})
        no_anonymous = load_config({"anonymous": False, "roles": {"alice": {"owns": {"orderId": ["1001"]}}, "bob": {"owns": {"orderId": ["2002"]}}}})
        self.assertFalse(no_anonymous.anonymous)

    def test_unsecured_and_empty_paths_skipped(self):
        operations = list_operations({"openapi": "3.0.0", "security": [{"apiKey": []}], "paths": {
            "/public": {"get": {"operationId": "public", "security": []}},
            "/ping": {"get": {"operationId": "ping"}},
            "/things/{thingId}": {"get": {"operationId": "thing", "parameters": [{"name": "thingId", "in": "path", "required": True}]}},
        }})
        config = load_config({"roles": {"alice": {}, "bob": {"owns": {"otherId": ["9"]}}}})
        probes = build_plan(operations, config)
        self.assertEqual([(probe.operation_id, probe.actor, probe.path) for probe in probes], [("ping", "anonymous", "/ping")])
        with self.assertRaises(ConfigError):
            build_plan(operations, "not-config")


if __name__ == "__main__":
    unittest.main()
