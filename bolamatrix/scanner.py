"""Deterministic probe planning, HTTP execution and BOLA classification."""
from __future__ import annotations

import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import quote

from .config import ConfigError, ScanConfig

SAFE_METHODS = ("get",)
WRITE_METHODS = ("post", "put", "patch", "delete")
_METHOD_ORDER = {"get": 0, "post": 1, "put": 2, "patch": 3, "delete": 4}
_PATH_PARAM = re.compile(r"\{([^{}]+)\}")


@dataclass(frozen=True)
class Probe:
    probe_id: str
    method: str
    template: str
    path: str
    operation_id: str
    actor: str
    owner: str | None
    param: str | None
    value: str | None
    kind: str

    def to_dict(self):
        return {
            "probe_id": self.probe_id,
            "method": self.method.upper(),
            "template": self.template,
            "path": self.path,
            "operation_id": self.operation_id,
            "actor": self.actor,
            "owner": self.owner,
            "param": self.param,
            "value": self.value,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class ResponseRecord:
    status: int | None
    content_type: str
    body: str
    length: int
    truncated: bool = False
    error: str | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def substitute_path(template, values):
    def replace(match):
        name = match.group(1)
        if name not in values:
            raise ConfigError("no value for path parameter: " + name)
        return quote(values[name], safe="")

    return _PATH_PARAM.sub(replace, template)


def build_plan(operations, config, include_writes=False):
    """Build actor probes WITHOUT embedding auth header values."""
    if not isinstance(config, ScanConfig):
        raise ConfigError("config must be a ScanConfig")
    allowed = set(SAFE_METHODS) | (set(WRITE_METHODS) if include_writes else set())
    probes = []
    ordered = sorted(operations, key=lambda op: (op.path, _METHOD_ORDER.get(op.method.lower(), 99)))
    for op in ordered:
        method = op.method.lower()
        if method not in allowed or not op.secured:
            continue
        params = list(op.path_params)
        if not params:
            if config.anonymous:
                probes.append(Probe("", method, op.path, op.path, op.operation_id, "anonymous", None, None, None, "anonymous"))
            continue
        for target in params:
            values = config.values_for(target)
            if not values:
                continue
            fill = {}
            fillable = True
            for other in params:
                if other == target:
                    continue
                other_values = config.values_for(other)
                if not other_values:
                    fillable = False
                    break
                fill[other] = other_values[0]
            if not fillable:
                continue
            for value in values:
                owners = config.owners_of(target, value)
                if not owners:
                    continue
                mapping = dict(fill)
                mapping[target] = value
                concrete = substitute_path(op.path, mapping)
                for role in config.roles:
                    if role.owns_value(target, value):
                        continue
                    probes.append(Probe("", method, op.path, concrete, op.operation_id, role.name, owners[0], target, value, "cross_role"))
                if config.anonymous:
                    probes.append(Probe("", method, op.path, concrete, op.operation_id, "anonymous", owners[0], target, value, "anonymous"))
    return tuple(
        Probe(f"p{index:03d}", probe.method, probe.template, probe.path, probe.operation_id, probe.actor, probe.owner, probe.param, probe.value, probe.kind)
        for index, probe in enumerate(probes, start=1)
    )


def plan_to_dict(plan, include_writes=False, spec_label=None):
    payload = {"include_writes": bool(include_writes), "count": len(plan), "probes": [probe.to_dict() for probe in plan]}
    if spec_label is not None:
        payload["spec"] = str(spec_label)
    return payload


def http_request(base_url, method, path, headers, timeout, max_body=65536):
    """Execute one request without following redirects and truncate the body safely."""
    url = base_url.rstrip("/") + path
    request_headers = {"Accept": "application/json", "User-Agent": "BOLA-Matrix/1.0"}
    request_headers.update(headers or {})
    data = None
    upper = method.upper()
    if upper in ("POST", "PUT", "PATCH"):
        data = b"{}"
        request_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=data, headers=request_headers, method=upper)
    opener = urllib.request.build_opener(_NoRedirect)
    status = None
    content_type = ""
    raw = b""
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            content_type = response.headers.get("Content-Type", "")
            raw = response.read(max_body + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        content_type = exc.headers.get("Content-Type", "") if exc.headers else ""
        try:
            raw = exc.read(max_body + 1) if exc.fp is not None else b""
        except OSError:
            raw = b""
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return ResponseRecord(None, "", "", 0, False, str(reason))
    truncated = len(raw) > max_body
    body = raw[:max_body].decode("utf-8", errors="replace")
    return ResponseRecord(status, content_type, body, len(raw), truncated, None)
