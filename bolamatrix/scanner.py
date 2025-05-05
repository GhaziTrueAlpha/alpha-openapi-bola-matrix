"""Deterministic probe planning, HTTP execution and BOLA classification."""
from __future__ import annotations

import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote

from .config import ConfigError, ScanConfig, validate_base_url
from .similarity import is_generic_page, response_similarity

SAFE_METHODS = ("get",)
WRITE_METHODS = ("post", "put", "patch", "delete")
SIMILARITY_THRESHOLD = 0.75
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_METHOD_ORDER = {"get": 0, "post": 1, "put": 2, "patch": 3, "delete": 4}
_PATH_PARAM = re.compile(r"\{([^{}]+)\}")
FINDING_TITLES = {
    "BOLA_READ": "Cross-role read exposes another role's resource",
    "BOLA_WRITE": "Cross-role write accepted on another role's resource",
    "AUTH_BYPASS_READ": "Anonymous read accepted on a secured resource",
    "AUTH_BYPASS_WRITE": "Anonymous write accepted on a secured resource",
}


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


def _is_2xx(record):
    return record is not None and record.error is None and record.status is not None and 200 <= record.status < 300


def classify_probe(probe, actor_response, owner_response):
    """Return (outcome, reason, finding_type, severity, similarity)."""
    if actor_response.error is not None or actor_response.status is None:
        return "error", "request failed: " + (actor_response.error or "unknown error"), None, None, None
    if not _is_2xx(actor_response):
        return "denied", f"HTTP {actor_response.status}", None, None, None
    generic = is_generic_page(actor_response.body, actor_response.content_type)
    if probe.method.lower() in WRITE_METHODS:
        if generic:
            return "review", "2xx write response looks like a generic login/error page", None, None, None
        if probe.actor == "anonymous":
            return "finding", "anonymous write accepted on a secured operation", "AUTH_BYPASS_WRITE", "critical", None
        return "finding", "cross-role write accepted on a secured operation", "BOLA_WRITE", "high", None
    owner_ok = _is_2xx(owner_response)
    similarity = None
    if owner_ok:
        similarity = response_similarity(actor_response.body, actor_response.content_type, owner_response.body, owner_response.content_type)
        if generic:
            return "review", "2xx read response looks like a generic login/error page", None, None, similarity
        if similarity >= SIMILARITY_THRESHOLD:
            if probe.actor == "anonymous":
                return "finding", f"anonymous response matches owner baseline (similarity {similarity:.2f})", "AUTH_BYPASS_READ", "critical", similarity
            return "finding", f"cross-role response matches owner baseline (similarity {similarity:.2f})", "BOLA_READ", "high", similarity
        return "review", f"2xx response differs from owner baseline (similarity {similarity:.2f})", None, None, similarity
    if generic:
        return "review", "2xx response looks generic and owner baseline was not 2xx", None, None, None
    if probe.actor == "anonymous":
        return "finding", "anonymous read succeeded while owner baseline was not 2xx", "AUTH_BYPASS_READ", "critical", None
    return "review", "owner baseline was not 2xx; manual review required", None, None, None


def execute_scan(operations, config, base_url, include_writes=False, fetcher=None, max_body=65536):
    """Run the probe plan, compare against owner baselines and return a report dict."""
    base_url = validate_base_url(base_url)
    if not isinstance(config, ScanConfig):
        raise ConfigError("config must be a ScanConfig")
    plan = build_plan(operations, config, include_writes=include_writes)
    roles = {role.name: role for role in config.roles}

    def fetch_for(actor, method, path):
        headers = {} if actor == "anonymous" else roles[actor].headers_dict()
        try:
            if fetcher is None:
                return http_request(base_url, method, path, headers, config.timeout, max_body)
            return fetcher(method.upper(), path, headers, config.timeout, max_body)
        except Exception as exc:
            return ResponseRecord(None, "", "", 0, False, str(exc))

    baseline_cache = {}
    raw_rows = []
    candidates = []
    for probe in plan:
        actor_response = fetch_for(probe.actor, probe.method, probe.path)
        owner_response = None
        if probe.owner is not None:
            key = (probe.method, probe.path, probe.owner)
            if key not in baseline_cache:
                baseline_cache[key] = fetch_for(probe.owner, probe.method, probe.path)
            owner_response = baseline_cache[key]
        outcome, reason, finding_type, severity, similarity = classify_probe(probe, actor_response, owner_response)
        row = {
            "probe_id": probe.probe_id,
            "method": probe.method.upper(),
            "template": probe.template,
            "path": probe.path,
            "operation_id": probe.operation_id,
            "actor": probe.actor,
            "owner": probe.owner,
            "param": probe.param,
            "value": probe.value,
            "kind": probe.kind,
            "actor_status": actor_response.status,
            "owner_status": None if owner_response is None else owner_response.status,
            "similarity": None if similarity is None else round(similarity, 4),
            "outcome": outcome,
            "reason": reason,
            "finding_id": None,
        }
        raw_rows.append(row)
        if finding_type is not None:
            candidates.append((SEVERITY_ORDER.get(severity, 9), probe.probe_id, probe, row, finding_type, severity))
    candidates.sort(key=lambda item: (item[0], item[1]))
    findings = []
    for index, (_, _, probe, row, finding_type, severity) in enumerate(candidates, start=1):
        finding_id = f"F-{index:03d}"
        row["finding_id"] = finding_id
        findings.append({
            "id": finding_id,
            "type": finding_type,
            "severity": severity,
            "title": FINDING_TITLES[finding_type],
            "method": probe.method.upper(),
            "template": probe.template,
            "path": probe.path,
            "operation_id": probe.operation_id,
            "actor": probe.actor,
            "owner": probe.owner,
            "param": probe.param,
            "value": probe.value,
            "actor_status": row["actor_status"],
            "owner_status": row["owner_status"],
            "similarity": row["similarity"],
            "detail": row["reason"],
        })
    summary = {
        "operations": len(operations),
        "planned_probes": len(plan),
        "findings": len(findings),
        "critical": sum(1 for finding in findings if finding["severity"] == "critical"),
        "high": sum(1 for finding in findings if finding["severity"] == "high"),
        "review": sum(1 for row in raw_rows if row["outcome"] == "review"),
        "denied": sum(1 for row in raw_rows if row["outcome"] == "denied"),
        "errors": sum(1 for row in raw_rows if row["outcome"] == "error"),
    }
    return {
        "tool": "BOLA Matrix OpenAPI Auth Tester",
        "base_url": base_url,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "mode": {"include_writes": bool(include_writes), "anonymous": config.anonymous, "roles": list(config.role_names())},
        "summary": summary,
        "findings": findings,
        "probes": raw_rows,
    }
