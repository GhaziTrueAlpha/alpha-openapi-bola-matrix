"""Deterministic probe planning for BOLA Matrix."""
from __future__ import annotations

import re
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
