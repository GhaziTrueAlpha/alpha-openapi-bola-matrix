"""Response similarity scoring and generic login/error page heuristics."""
from __future__ import annotations

import json
import re


def _scalar(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return ("%.6f" % value).rstrip("0").rstrip(".")
    return str(value).strip().lower()[:120]


def _flatten_json(value, path="$"):
    tokens = []
    if isinstance(value, dict):
        if not value:
            tokens.append(path + "={}")
        for key in sorted(value, key=lambda item: str(item)):
            tokens.extend(_flatten_json(value[key], path + "." + str(key).lower()))
    elif isinstance(value, list):
        if not value:
            tokens.append(path + "=[]")
        for item in value:
            tokens.extend(_flatten_json(item, path + "[]"))
    else:
        tokens.append(path + "=" + _scalar(value))
    return tokens


def _json_tokens(body, content_type):
    text = (body or "").strip()
    if not text:
        return None
    looks_json = "json" in (content_type or "").lower() or text[:1] in "{[\""
    if not looks_json:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None
    return _flatten_json(parsed)


def _word_tokens(body):
    return re.findall(r"[a-z0-9_]+", (body or "").lower())[:500]


def _jaccard(left, right):
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    left_set, right_set = set(left), set(right)
    return len(left_set & right_set) / len(left_set | right_set)


def response_similarity(body_a, content_type_a, body_b, content_type_b):
    """Return 0..1 similarity with JSON leaf-token Jaccard or normalized word Jaccard."""
    text_a, text_b = body_a or "", body_b or ""
    if not text_a.strip() and not text_b.strip():
        return 1.0
    json_a = _json_tokens(text_a, content_type_a)
    json_b = _json_tokens(text_b, content_type_b)
    if json_a is not None and json_b is not None:
        if json_a == json_b:
            return 1.0
        return round(_jaccard(json_a, json_b), 4)
    if text_a.strip().lower() == text_b.strip().lower():
        return 1.0
    return round(_jaccard(_word_tokens(text_a), _word_tokens(text_b)), 4)


def is_generic_page(body, content_type):
    """True for HTML login/error pages or JSON error-only payloads that should not count as findings."""
    text = (body or "").strip()
    low = text.lower()
    ctype = (content_type or "").lower()
    if "json" in ctype or low[:1] in "{[":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            keys = {str(key).lower() for key in parsed}
            if keys and keys <= {"error", "message", "detail", "status", "code", "timestamp", "path", "title"}:
                joined = " ".join(str(value) for value in parsed.values()).lower()
                if any(word in joined for word in ("error", "unauthorized", "forbidden", "denied", "not found", "login", "invalid")):
                    return True
    if "text/html" in ctype or "<html" in low or "<form" in low:
        return any(marker in low for marker in ("<form", "sign in", "log in", "login", "unauthorized", "forbidden", "access denied", "not authorized"))
    return False
