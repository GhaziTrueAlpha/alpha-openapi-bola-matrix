"""OpenAPI 3 JSON loading and operation discovery without third-party dependencies."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

HTTP_METHODS = ("get", "post", "put", "patch", "delete")
_METHOD_ORDER = {method: index for index, method in enumerate(HTTP_METHODS)}
_PATH_PARAM = re.compile(r"\{([^{}]+)\}")
_SERVER_VAR = re.compile(r"\{([^{}]+)\}")


class SpecError(ValueError):
    """Raised when an OpenAPI document cannot be parsed or is unsupported."""


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    operation_id: str
    summary: str
    path_params: tuple[str, ...]
    secured: bool
    servers: tuple[str, ...]
    tags: tuple[str, ...] = ()

    def to_dict(self):
        return {
            "method": self.method,
            "path": self.path,
            "operation_id": self.operation_id,
            "summary": self.summary,
            "path_params": list(self.path_params),
            "secured": self.secured,
            "servers": list(self.servers),
            "tags": list(self.tags),
        }


def _resolve_pointer(document, pointer):
    if not pointer.startswith("#/"):
        raise SpecError("only local JSON pointer $ref values are supported: " + pointer)
    node = document
    for raw in pointer[2:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list):
            try:
                index = int(token)
            except ValueError as exc:
                raise SpecError("unresolvable $ref: " + pointer) from exc
            if index < 0 or index >= len(node):
                raise SpecError("unresolvable $ref: " + pointer)
            node = node[index]
        else:
            raise SpecError("unresolvable $ref: " + pointer)
    return node


def resolve_ref(document, node, seen=None):
    """Resolve a local $ref chain, rejecting cycles and remote references."""
    if not isinstance(node, dict) or "$ref" not in node:
        return node
    ref = node["$ref"]
    if not isinstance(ref, str):
        raise SpecError("$ref must be a string")
    trail = set() if seen is None else set(seen)
    if ref in trail:
        raise SpecError("cyclic $ref detected: " + ref)
    trail.add(ref)
    return resolve_ref(document, _resolve_pointer(document, ref), trail)


def validate_spec(spec):
    if not isinstance(spec, dict):
        raise SpecError("OpenAPI document must be a JSON object")
    version = spec.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        raise SpecError("only OpenAPI 3.x documents are supported")
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        raise SpecError("spec.paths must be an object")
    for path, item in paths.items():
        if not isinstance(path, str) or not path.startswith("/"):
            raise SpecError("path must start with '/': " + str(path))
        if not isinstance(item, dict):
            raise SpecError("path item must be an object: " + path)
        for method in HTTP_METHODS:
            if method in item and not isinstance(item[method], dict):
                raise SpecError("operation must be an object: " + method.upper() + " " + path)
    servers = spec.get("servers", [])
    if servers is not None and not isinstance(servers, list):
        raise SpecError("spec.servers must be a list")


def resolve_server_url(server):
    """Substitute server URL variables from their declared defaults."""
    if not isinstance(server, dict):
        raise SpecError("server entry must be an object")
    url = server.get("url")
    if not isinstance(url, str) or not url.strip():
        raise SpecError("server.url must be a non-empty string")
    variables = server.get("variables", {}) or {}
    if not isinstance(variables, dict):
        raise SpecError("server.variables must be an object")

    def replace(match):
        name = match.group(1)
        variable = variables.get(name)
        if not isinstance(variable, dict) or "default" not in variable:
            raise SpecError("server variable has no default: " + name)
        return str(variable["default"])

    return _SERVER_VAR.sub(replace, url.strip())


def load_spec(source):
    """Load an OpenAPI 3 JSON document from a path or dict."""
    if isinstance(source, dict):
        spec = source
    else:
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SpecError(f"cannot read spec {path}: {exc}") from exc
        try:
            spec = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SpecError(f"spec must be JSON OpenAPI 3 (YAML is not supported): {exc.msg} at line {exc.lineno}") from exc
    validate_spec(spec)
    return spec


def list_operations(spec):
    """Return sorted HTTP operations with merged path-level parameters and auth flags."""
    validate_spec(spec)
    operations = []
    seen_ids = set()
    for path in sorted(spec.get("paths", {})):
        item = spec["paths"][path]
        path_parameters = item.get("parameters", []) or []
        if not isinstance(path_parameters, list):
            raise SpecError("parameters must be a list at path " + path)
        resolved_path = [resolve_ref(spec, param) for param in path_parameters]
        for method in HTTP_METHODS:
            if method not in item:
                continue
            operation = item[method]
            op_parameters = operation.get("parameters", []) or []
            if not isinstance(op_parameters, list):
                raise SpecError("parameters must be a list for " + method.upper() + " " + path)
            resolved_op = [resolve_ref(spec, param) for param in op_parameters]
            merged = {}
            for param in resolved_path + resolved_op:
                if not isinstance(param, dict) or "name" not in param or "in" not in param:
                    raise SpecError("invalid parameter definition in " + method.upper() + " " + path)
                merged[(str(param["in"]), str(param["name"]))] = param
            declared_path = {name for (location, name) in merged if location == "path"}
            template_params = tuple(_PATH_PARAM.findall(path))
            for name in template_params:
                if name not in declared_path:
                    raise SpecError("path parameter {" + name + "} is not declared for " + method.upper() + " " + path)
            security = operation.get("security", spec.get("security", []))
            if security is None:
                security = []
            if not isinstance(security, list):
                raise SpecError("security must be a list for " + method.upper() + " " + path)
            if any(not isinstance(req, dict) for req in security):
                raise SpecError("security requirements must be objects for " + method.upper() + " " + path)
            secured = any(len(req) > 0 for req in security)
            raw_servers = operation.get("servers") or item.get("servers") or spec.get("servers") or []
            if not isinstance(raw_servers, list):
                raise SpecError("servers must be a list for " + method.upper() + " " + path)
            servers = tuple(resolve_server_url(server) for server in raw_servers)
            operation_id = operation.get("operationId") or (method + "_" + re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_").lower())
            if not isinstance(operation_id, str) or not operation_id.strip():
                raise SpecError("operationId must be a non-empty string for " + method.upper() + " " + path)
            if operation_id in seen_ids:
                raise SpecError("duplicate operationId: " + operation_id)
            seen_ids.add(operation_id)
            summary = operation.get("summary") or operation.get("description") or ""
            tags = operation.get("tags", []) or []
            if not isinstance(tags, list):
                raise SpecError("tags must be a list for " + method.upper() + " " + path)
            operations.append(Operation(method, path, operation_id, str(summary), template_params, secured, servers, tuple(str(tag) for tag in tags)))
    operations.sort(key=lambda op: (op.path, _METHOD_ORDER.get(op.method, 99)))
    return operations
