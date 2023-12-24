"""Role, header and resource-ownership configuration for BOLA scans."""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

_ROLE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection"}
_TOP_LEVEL_KEYS = {"roles", "anonymous", "timeout", "base_url"}


class ConfigError(ValueError):
    """Raised when config JSON or runtime scan options are invalid."""


def validate_base_url(url):
    if not isinstance(url, str) or not url.strip():
        raise ConfigError("base URL required")
    value = url.strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError("base URL must use http or https and include a host")
    if parsed.query or parsed.fragment:
        raise ConfigError("base URL must not contain a query string or fragment")
    return value.rstrip("/")


@dataclass(frozen=True)
class Role:
    name: str
    headers: tuple[tuple[str, str], ...]
    owns: tuple[tuple[str, tuple[str, ...]], ...]

    def headers_dict(self):
        return dict(self.headers)

    def owns_param(self, param):
        for key, values in self.owns:
            if key == param:
                return values
        return ()

    def owns_value(self, param, value):
        return value in self.owns_param(param)


@dataclass(frozen=True)
class ScanConfig:
    roles: tuple[Role, ...]
    anonymous: bool = True
    timeout: float = 5.0
    base_url: str | None = None

    def role(self, name):
        for role in self.roles:
            if role.name == name:
                return role
        raise ConfigError("unknown role: " + str(name))

    def role_names(self):
        return tuple(role.name for role in self.roles)

    def values_for(self, param):
        values = []
        for role in self.roles:
            for value in role.owns_param(param):
                if value not in values:
                    values.append(value)
        return tuple(values)

    def owners_of(self, param, value):
        return tuple(role.name for role in self.roles if role.owns_value(param, value))


def _parse_headers(raw, role_name):
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise ConfigError("headers for role " + role_name + " must be an object")
    seen = set()
    pairs = []
    for name, value in raw.items():
        if not isinstance(name, str) or not _HEADER_NAME.match(name.strip()):
            raise ConfigError("invalid header name for role " + role_name + ": " + str(name))
        clean = name.strip()
        if clean.lower() in _FORBIDDEN_HEADERS:
            raise ConfigError("header not allowed in config: " + clean)
        if clean.lower() in seen:
            raise ConfigError("duplicate header for role " + role_name + ": " + clean)
        if not isinstance(value, str) or any(ch in value for ch in "\r\n"):
            raise ConfigError("header value for " + clean + " must be a single-line string")
        if len(value) > 4096:
            raise ConfigError("header value too long for " + clean)
        seen.add(clean.lower())
        pairs.append((clean, value.strip()))
    return tuple(pairs)


def _parse_owns(raw, role_name):
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise ConfigError("owns for role " + role_name + " must be an object")
    result = []
    for param, raw_values in raw.items():
        if not isinstance(param, str) or not param.strip() or any(ch in param for ch in "{} \t\r\n/"):
            raise ConfigError("invalid resource parameter name for role " + role_name + ": " + str(param))
        if not isinstance(raw_values, list):
            raise ConfigError("owns." + param + " must be a list of ids")
        values = []
        for item in raw_values:
            if isinstance(item, bool) or not isinstance(item, (str, int)):
                raise ConfigError("resource ids for " + param + " must be strings or integers")
            text = str(item).strip()
            if not text or len(text) > 200 or any(ord(ch) < 32 for ch in text):
                raise ConfigError("invalid resource id for " + param)
            if text not in values:
                values.append(text)
        result.append((param, tuple(values)))
    return tuple(result)


def load_config(source):
    """Load ScanConfig from a path, dict or existing ScanConfig."""
    if isinstance(source, ScanConfig):
        return source
    if isinstance(source, dict):
        data = source
    elif isinstance(source, (str, Path)):
        path = Path(source)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError("cannot read config: " + str(exc)) from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError("config must be valid JSON: " + exc.msg) from exc
    else:
        raise ConfigError("config must be a JSON object or file path")
    if not isinstance(data, dict):
        raise ConfigError("config must be a JSON object")
    unknown = sorted(set(data) - _TOP_LEVEL_KEYS)
    if unknown:
        raise ConfigError("unknown config keys: " + ", ".join(unknown))
    raw_roles = data.get("roles")
    if not isinstance(raw_roles, dict) or not raw_roles:
        raise ConfigError("config.roles must be a non-empty object")
    roles = []
    for name, raw_role in raw_roles.items():
        if not isinstance(name, str) or not _ROLE_NAME.match(name):
            raise ConfigError("invalid role name: " + str(name))
        if not isinstance(raw_role, dict):
            raise ConfigError("role " + name + " must be an object")
        roles.append(Role(name, _parse_headers(raw_role.get("headers"), name), _parse_owns(raw_role.get("owns"), name)))
    anonymous = data.get("anonymous", True)
    if not isinstance(anonymous, bool):
        raise ConfigError("anonymous must be a boolean")
    timeout = data.get("timeout", 5.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0.1 <= float(timeout) <= 60.0:
        raise ConfigError("timeout must be a number between 0.1 and 60 seconds")
    base_url = data.get("base_url")
    if base_url is not None:
        base_url = validate_base_url(base_url)
    return ScanConfig(tuple(roles), anonymous, float(timeout), base_url)
