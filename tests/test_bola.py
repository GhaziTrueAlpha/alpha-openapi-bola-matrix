import io
import json
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bola_matrix as cli
from bolamatrix.config import ConfigError, load_config, validate_base_url
from bolamatrix.report import MAX_CELL, md_escape, to_json, to_markdown, to_text
from bolamatrix.scanner import ResponseRecord, build_plan, execute_scan, http_request, plan_to_dict, substitute_path
from bolamatrix.similarity import is_generic_page, response_similarity
from bolamatrix.spec import SpecError, list_operations, load_spec, resolve_server_url

SPEC_PATH = ROOT / "fixtures" / "shop-openapi.json"
ROLES_PATH = ROOT / "fixtures" / "roles.json"
ORDERS = {
    "1001": {"id": "1001", "owner": "owner", "total": 42, "items": ["widget", "gizmo"]},
    "2002": {"id": "2002", "owner": "owner", "total": 17, "items": ["spool"]},
}
OWNERS = {"1001": "alice", "2002": "bob", "cart-a": "alice", "cart-b": "bob"}
CARTS = {
    "cart-a": {"id": "cart-a", "owner": "owner", "items": ["widget"]},
    "cart-b": {"id": "cart-b", "owner": "owner", "items": ["spool"]},
}


class ShopHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _role(self):
        header = self.headers.get("Authorization", "")
        return {"Bearer alice-token": "alice", "Bearer bob-token": "bob"}.get(header)

    def _send(self, status, payload=None):
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        role = self._role()
        parts = self.path.strip("/").split("/")
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        if len(parts) == 2 and parts[0] == "orders":
            if role is None:
                return self._send(401, {"error": "unauthorized"})
            order = ORDERS.get(parts[1])
            if order is None:
                return self._send(404, {"error": "not found"})
            return self._send(200, order)
        if len(parts) == 2 and parts[0] == "carts":
            cart = CARTS.get(parts[1])
            if cart is None:
                return self._send(404, {"error": "not found"})
            if role is None or role == OWNERS.get(parts[1]):
                return self._send(200, cart)
            return self._send(403, {"error": "forbidden"})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self):
        role = self._role()
        parts = self.path.strip("/").split("/")
        if len(parts) == 2 and parts[0] == "orders":
            if role is None:
                return self._send(401, {"error": "unauthorized"})
            if parts[1] not in ORDERS:
                return self._send(404, {"error": "not found"})
            if role != OWNERS.get(parts[1]):
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"deleted": parts[1]})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
        role = self._role()
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "orders" and parts[2] == "items":
            if role is None:
                return self._send(401, {"error": "unauthorized"})
            if parts[1] not in ORDERS:
                return self._send(404, {"error": "not found"})
            return self._send(200, {"orderId": parts[1], "added": "widget"})
        return self._send(404, {"error": "not found"})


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
        with self.assertRaises(SpecError):
            list_operations({"openapi": "3.0.0", "paths": {"/x": {"get": {"security": [None]}}}})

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

    def test_cyclic_refs_server_variables_and_path_inheritance(self):
        cyclic = {
            "openapi": "3.0.0",
            "paths": {"/x/{id}": {"get": {"operationId": "x", "parameters": [{"$ref": "#/components/parameters/A"}]}}},
            "components": {"parameters": {"A": {"$ref": "#/components/parameters/B"}, "B": {"$ref": "#/components/parameters/A"}}},
        }
        with self.assertRaises(SpecError) as ctx:
            list_operations(cyclic)
        self.assertIn("cyclic $ref", str(ctx.exception))

        with self.assertRaises(SpecError) as ctx:
            list_operations({"openapi": "3.0.0", "paths": {"/orders/{orderId}": {"get": {"operationId": "missingParam"}}}})
        self.assertIn("not declared", str(ctx.exception))

        with self.assertRaises(SpecError):
            list_operations({"openapi": "3.0.0", "paths": {"/a": {"get": {"operationId": "dup"}}, "/b": {"get": {"operationId": "dup"}}}})

        self.assertEqual(resolve_server_url({"url": "https://{env}.example.test:{port}/api", "variables": {"env": {"default": "staging"}, "port": {"default": "8443"}}}), "https://staging.example.test:8443/api")
        with self.assertRaises(SpecError):
            resolve_server_url({"url": "https://{env}.example.test", "variables": {}})

        custom = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://{region}.api.test", "variables": {"region": {"default": "us"}}}],
            "security": [{"bearer": []}],
            "paths": {
                "/things/{id}/notes/{noteId}": {
                    "parameters": [{"name": "id", "in": "path", "required": True}, {"$ref": "#/components/parameters/NoteId"}],
                    "get": {
                        "operationId": "getNote",
                        "parameters": [{"name": "id", "in": "path", "required": True, "description": "override"}],
                        "servers": [{"url": "https://override.test"}],
                    },
                }
            },
            "components": {"parameters": {"NoteId": {"name": "noteId", "in": "path", "required": True}}},
        }
        operation = list_operations(custom)[0]
        self.assertEqual(operation.path_params, ("id", "noteId"))
        self.assertEqual(operation.servers, ("https://override.test",))
        self.assertTrue(operation.secured)
        self.assertEqual(operation.summary, "")

        base = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://{region}.api.test", "variables": {"region": {"default": "eu"}}}],
            "paths": {"/things/{id}": {"get": {"operationId": "thing", "parameters": [{"name": "id", "in": "path", "required": True}]}}},
        }
        self.assertEqual(list_operations(base)[0].servers, ("https://eu.api.test",))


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
            {"roles": {"alice": {"headers": {"Authorization": "a", "authorization": "b"}}}},
            {"roles": {"alice": {"headers": {"Bad Header": "x"}}}},
            {"roles": {"alice": {"owns": {"id": "1"}}}},
            {"roles": {"alice": {"owns": {"id": [True]}}}},
            {"roles": {"alice": {"owns": {"bad name": ["1"]}}}},
            {"roles": {"alice": {}}, "anonymous": "yes"},
            {"roles": {"alice": {}}, "timeout": 0.01},
            {"roles": {"alice": {}}, "timeout": True},
            {"roles": {"alice": {}}, "base_url": "ftp://example.test"},
            {"roles": {"alice": {}}, "base_url": "https://example.test/api?x=1"},
            {"roles": {"alice": {}}, "base_url": "https://example.test/#frag"},
            {"roles": {"alice": {}}, "extra": True},
        ]
        for bad in bad_configs:
            with self.subTest(bad=bad):
                with self.assertRaises(ConfigError):
                    load_config(bad)
        with self.assertRaises(ConfigError):
            load_config(ROOT / "fixtures" / "missing-roles.json")
        self.assertEqual(validate_base_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")
        self.assertEqual(load_config({"roles": {"alice": {}}, "base_url": "https://api.test/v1/"}).base_url, "https://api.test/v1")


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
        carts = [probe for probe in probes if probe.operation_id == "getCart"]
        self.assertEqual([(p.actor, p.path, p.owner, p.kind) for p in carts], [
            ("bob", "/carts/cart-a", "alice", "cross_role"),
            ("anonymous", "/carts/cart-a", "alice", "anonymous"),
            ("alice", "/carts/cart-b", "bob", "cross_role"),
            ("anonymous", "/carts/cart-b", "bob", "anonymous"),
        ])
        orders = [probe for probe in probes if probe.operation_id == "getOrder"]
        self.assertEqual([(p.actor, p.path, p.owner, p.kind) for p in orders], [
            ("bob", "/orders/1001", "alice", "cross_role"),
            ("anonymous", "/orders/1001", "alice", "anonymous"),
            ("alice", "/orders/2002", "bob", "cross_role"),
            ("anonymous", "/orders/2002", "bob", "anonymous"),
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


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), ShopHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.operations = list_operations(load_spec(SPEC_PATH))
        cls.config = load_config(ROLES_PATH)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def test_safe_scan_finds_bola_reads_and_anonymous_cart_bypass(self):
        report = execute_scan(self.operations, self.config, self.base_url, include_writes=False)
        summary = report["summary"]
        self.assertEqual(summary["planned_probes"], 8)
        self.assertEqual(summary["findings"], 4)
        self.assertEqual(summary["critical"], 2)
        self.assertEqual(summary["high"], 2)
        self.assertEqual(summary["denied"], 4)
        self.assertEqual(summary["review"], 0)
        self.assertEqual(summary["errors"], 0)
        signatures = [(f["id"], f["severity"], f["type"], f["actor"], f["owner"], f["path"], f["actor_status"]) for f in report["findings"]]
        self.assertEqual(signatures, [
            ("F-001", "critical", "AUTH_BYPASS_READ", "anonymous", "alice", "/carts/cart-a", 200),
            ("F-002", "critical", "AUTH_BYPASS_READ", "anonymous", "bob", "/carts/cart-b", 200),
            ("F-003", "high", "BOLA_READ", "bob", "alice", "/orders/1001", 200),
            ("F-004", "high", "BOLA_READ", "alice", "bob", "/orders/2002", 200),
        ])
        for finding in report["findings"]:
            self.assertEqual(finding["similarity"], 1.0)
        self.assertEqual([row["outcome"] for row in report["probes"]], ["denied", "finding", "denied", "finding", "finding", "denied", "finding", "denied"])
        self.assertNotIn("alice-token", json.dumps(report))
        self.assertEqual(report["mode"]["roles"], ["alice", "bob"])

    def test_write_scan_finds_cross_role_writes_and_rejects_anonymous(self):
        report = execute_scan(self.operations, self.config, self.base_url, include_writes=True)
        summary = report["summary"]
        self.assertEqual(summary["planned_probes"], 16)
        self.assertEqual(summary["findings"], 6)
        self.assertEqual(summary["critical"], 2)
        self.assertEqual(summary["high"], 4)
        self.assertEqual(summary["denied"], 10)
        writes = [f for f in report["findings"] if f["type"] == "BOLA_WRITE"]
        self.assertEqual(len(writes), 2)
        self.assertEqual({(f["actor"], f["owner"], f["path"]) for f in writes}, {("alice", "bob", "/orders/2002/items"), ("bob", "alice", "/orders/1001/items")})
        self.assertTrue(all(f["method"] == "POST" and f["severity"] == "high" for f in writes))
        self.assertFalse(any("deleted" in f["detail"] for f in report["findings"]))

    def test_fake_fetcher_reviews_generic_pages_and_captures_errors(self):
        owners = {"/carts/cart-a": "alice", "/carts/cart-b": "bob", "/orders/1001": "alice", "/orders/2002": "bob"}
        login_html = "<html><body><form>Sign in to continue</form></body></html>"

        def fake_fetcher(method, path, headers, timeout, max_body):
            role = {"Bearer alice-token": "alice", "Bearer bob-token": "bob"}.get(headers.get("Authorization"))
            if role is None:
                return ResponseRecord(401, "application/json", '{"error":"unauthorized"}', 26)
            if path == "/carts/cart-a" and role == "bob":
                return ResponseRecord(None, "", "", 0, False, "timed out")
            if role == owners.get(path):
                body = json.dumps({"id": path.rsplit("/", 1)[-1], "secret": "owner-data"})
                return ResponseRecord(200, "application/json", body, len(body))
            return ResponseRecord(200, "text/html", login_html, len(login_html))

        report = execute_scan(self.operations, self.config, "http://fixture.test", include_writes=False, fetcher=fake_fetcher)
        summary = report["summary"]
        self.assertEqual(summary["planned_probes"], 8)
        self.assertEqual(summary["findings"], 0)
        self.assertEqual(summary["review"], 3)
        self.assertEqual(summary["denied"], 4)
        self.assertEqual(summary["errors"], 1)
        outcomes = [(row["probe_id"], row["actor"], row["path"], row["outcome"]) for row in report["probes"]]
        self.assertIn(("p001", "bob", "/carts/cart-a", "error"), outcomes)
        self.assertIn(("p003", "alice", "/carts/cart-b", "review"), outcomes)
        self.assertIn(("p005", "bob", "/orders/1001", "review"), outcomes)
        self.assertIn(("p007", "alice", "/orders/2002", "review"), outcomes)
        self.assertTrue(all(row["finding_id"] is None for row in report["probes"]))
        self.assertEqual(report["findings"], [])

    def test_http_request_truncates_and_does_not_follow_redirects(self):
        class MiniHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/big")
                    self.end_headers()
                    return
                body = b"x" * 200
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), MiniHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            big = http_request(base, "GET", "/big", {}, 3.0, max_body=50)
            self.assertEqual(big.status, 200)
            self.assertTrue(big.truncated)
            self.assertEqual(big.length, 51)
            self.assertEqual(len(big.body), 50)
            redirect = http_request(base, "GET", "/redirect", {}, 3.0)
            self.assertEqual(redirect.status, 302)
            self.assertEqual(redirect.body, "")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


class CliTests(unittest.TestCase):
    def run_cli(self, args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_list_and_plan_commands(self):
        code, out, _ = self.run_cli(["list", "--spec", str(SPEC_PATH), "--json"])
        self.assertEqual(code, 0)
        listed = json.loads(out)
        self.assertEqual(len(listed), 5)
        self.assertEqual(listed[0]["operation_id"], "getCart")
        code, out, _ = self.run_cli(["list", "--spec", str(SPEC_PATH)])
        self.assertEqual(code, 0)
        self.assertIn("getOrder", out)
        self.assertIn("public", out)

        code, out, _ = self.run_cli(["plan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["count"], 8)
        self.assertEqual(payload["probes"][0]["probe_id"], "p001")
        self.assertNotIn("alice-token", out)
        code, out, _ = self.run_cli(["plan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH), "--include-writes"])
        self.assertEqual(code, 0)
        self.assertIn("Planned 16 probes", out)
        self.assertIn("DELETE", out)

    def test_scan_cli_reports_exit_codes_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), ShopHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_url = f"http://127.0.0.1:{server.server_address[1]}"
            report_path = Path(tmp) / "out" / "report.json"
            markdown_path = Path(tmp) / "out" / "report.md"
            try:
                code, out, err = self.run_cli([
                    "scan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH), "--base-url", base_url,
                    "--report", str(report_path), "--markdown", str(markdown_path), "--json",
                ])
                self.assertEqual(code, 1)
                self.assertEqual(err, "")
                payload = json.loads(out)
                self.assertEqual(payload["summary"]["findings"], 4)
                self.assertEqual(json.loads(report_path.read_text(encoding="utf-8"))["summary"]["critical"], 2)
                markdown = markdown_path.read_text(encoding="utf-8")
                self.assertIn("# BOLA Matrix Report", markdown)
                self.assertIn("AUTH_BYPASS_READ", markdown)
                self.assertIn("## Summary", markdown)
                self.assertNotIn("alice-token", markdown)
                code, out, _ = self.run_cli([
                    "scan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH), "--base-url", base_url,
                    "--include-writes", "--fail-on", "critical",
                ])
                self.assertEqual(code, 1)
                self.assertIn("BOLA_WRITE", out)
                code, out, _ = self.run_cli([
                    "scan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH), "--base-url", base_url, "--fail-on", "none",
                ])
                self.assertEqual(code, 0)
                self.assertIn("4 findings", out)
                code, out, err = self.run_cli(["scan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH)])
                self.assertEqual(code, 2)
                self.assertIn("base URL required", err)
                code, out, err = self.run_cli(["scan", "--spec", str(SPEC_PATH), "--config", str(ROLES_PATH), "--base-url", base_url, "--timeout", "0.01"])
                self.assertEqual(code, 2)
                self.assertIn("timeout", err)
                code, out, err = self.run_cli(["list", "--spec", str(Path(tmp) / "missing.json")])
                self.assertEqual(code, 2)
                self.assertIn("cannot read spec", err)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_report_renderers_and_markdown_escaping(self):
        with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), ShopHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                report = execute_scan(list_operations(load_spec(SPEC_PATH)), load_config(ROLES_PATH), f"http://127.0.0.1:{server.server_address[1]}")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
        text = to_text(report)
        self.assertIn("4 findings (2 critical, 2 high)", text)
        self.assertIn("[CRITICAL] F-001 AUTH_BYPASS_READ", text)
        markdown = to_markdown(report)
        self.assertIn("## Findings", markdown)
        self.assertIn("## Summary", markdown)
        self.assertIn("## Probe Matrix", markdown)
        self.assertIn("| F-001 | critical | AUTH_BYPASS_READ |", markdown)
        self.assertEqual(json.loads(to_json(report))["summary"]["findings"], 4)
        self.assertEqual(md_escape("a|b\nc"), "a\\|b c")
        self.assertEqual(md_escape("back\\slash"), "back\\\\slash")
        self.assertEqual(len(md_escape("x" * 500)), MAX_CELL)
        report["findings"][0]["path"] = "orders|all\nnext"
        report["probes"][0]["reason"] = "bad|reason\nsecond line"
        escaped = to_markdown(report)
        self.assertIn("orders\\|all next", escaped)
        self.assertIn("bad\\|reason second line", escaped)


if __name__ == "__main__":
    unittest.main()
