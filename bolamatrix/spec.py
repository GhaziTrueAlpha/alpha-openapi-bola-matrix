"""OpenAPI 3 JSON loading and validation without third-party dependencies."""
from __future__ import annotations

import json
from pathlib import Path

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


class SpecError(ValueError):
    """Raised when an OpenAPI document cannot be parsed or is unsupported."""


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
