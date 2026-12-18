#!/usr/bin/env python3
"""Batch multi-role authorization differential checker (BOLA/BFLA/auth-bypass).

Complements Xalgorix's built-in single-request Go tool (`authz_matrix`) by
filling the gaps it does not cover:
  - Batch replay across many endpoints from a URL list or logged-in HAR file
  - Arbitrary N roles (>2 accounts) plus anonymous from a JSON config file
  - Read-only by default (mutating methods require --allow-mutating)
  - Strict host allowlist, non-redirect following, and default 3 RPS throttling
  - Credential-redacted JSON and Markdown reports for safe bug bounty triage

Dependencies: Python stdlib + requests.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import gzip
import io
import json
import re
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

import requests

HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
STATIC_EXTENSIONS = {
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3",
    ".pdf", ".zip", ".gz", ".br",
}

CREDENTIAL_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-access-token",
}

DYNAMIC_VOLATILE_KEYS = {
    "timestamp", "createdat", "updatedat", "modifiedat", "nonce",
    "csrftoken", "requestid", "reqid", "xrequestid", "traceid", "xtraceid",
    "correlationid", "sessionid", "sessiontoken", "etag", "epoch",
    "unixtime", "servertime", "generatedat", "responsetime", "durationms",
    "elapsedms",
}

COMMON_BOILERPLATE_KEYS = {
    "status", "ok", "success", "code", "error", "message", "type", "version",
    "page", "limit", "offset", "total", "currency", "locale", "timezone", "lang",
}
SOFT_ERROR_META_KEYS = {
    "errors", "detail", "details", "reason", "msg", "meta", "hint", "err",
    "errorcode", "trace", "path",
}

SENSITIVE_KEY_PARTS = (
    "email", "phone", "mobile", "address", "ssn", "nik", "ktp", "npwp",
    "token", "secret", "apikey", "password", "passwd", "iban", "cardnumber",
    "creditcard", "accountnumber", "accountno", "invoice", "order", "salary",
    "dob", "birthdate", "fullname", "username", "taxid", "userid", "ownerid",
    "customerid",
)

UUID_DYNAMIC_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
ISO_TIME_DYNAMIC_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})\b",
    re.IGNORECASE,
)
JWT_DYNAMIC_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
REQUEST_TOKEN_RE = re.compile(
    r"\b(?:nonce|csrf[_-]?token|request[_-]?id|req[_-]?id|trace[_-]?id|correlation[_-]?id|session[_-]?id)\s*[=:]\s*[a-z0-9._~+/-]+\b",
    re.IGNORECASE,
)
OBJECT_ID_PATH_RE = re.compile(r"(?:/|=)(?:\d+|[0-9a-f-]{12,})(?:/|$|\?)", re.IGNORECASE)

EMPTY_CANONICAL_BODIES = {"", "{}", "[]", "null"}
MAX_GUNZIP_BYTES = 5 * 1024 * 1024

PUBLIC_PATH_RE = re.compile(
    r"/(?:public|plans|pricing|health|healthz|ready|readyz|livez|status|version|"
    r"ping|metadata|openapi|swagger|docs|changelog|blog|faq|about|terms|privacy|"
    r"robots\.txt|sitemap\.xml|manifest\.json)(?:/|$)",
    re.IGNORECASE,
)
LOGIN_REDIRECT_RE = re.compile(
    r"(?:^|/)(?:login|log[-_]?in|signin|sign[-_]?in|sso|saml|oauth2?|"
    r"auth(?:/(?:login|signin|sso|saml|authorize))?|"
    r"unauthorized|unauthenticated|forbidden|access[-_]?denied)(?:[/?#]|$)",
    re.IGNORECASE,
)
GENERIC_PUBLIC_EMAIL_RE = re.compile(
    r"^(?:support|info|help|helpdesk|contact|contactus|sales|press|media|legal|"
    r"privacy|security|abuse|noreply|no-reply|donotreply|do-not-reply|"
    r"notifications?|customerservice|feedback|careers|jobs)@[^@\s]+\.[^@\s]+$",
    re.IGNORECASE,
)
SOFT_ERROR_STATUS_VALUES = {
    "error", "fail", "failed", "denied", "unauthorized",
    "forbidden", "unauthenticated", "access_denied", "access-denied",
}
SOFT_ERROR_CODES = {
    401, 403, "401", "403",
    "UNAUTHORIZED", "FORBIDDEN", "UNAUTHENTICATED", "ACCESS_DENIED",
}
AUTH_DENIAL_MSG_RE = re.compile(
    r"\b(?:unauthorized|unauthenticated|forbidden|access\s+denied|"
    r"permission\s+denied|not\s+authorized|login\s+required|"
    r"please\s+log\s*in|invalid\s+token|token\s+expired|session\s+expired)\b",
    re.IGNORECASE,
)
HTML_LOGIN_INPUT_RE = re.compile(
    r"""<input\b[^>]*\btype\s*=\s*["']?password["']?""",
    re.IGNORECASE,
)
HTML_LOGIN_FORM_RE = re.compile(
    r"""<form\b[^>]*\b(?:action|id|name)\s*=\s*["'][^"']*(?:login|log-in|signin|sign-in|auth|sso)""",
    re.IGNORECASE,
)
HTML_LOGIN_TITLE_RE = re.compile(
    r"<title[^>]*>[^<]*(?:sign\s*in|log\s*in|login|single\s*sign-on|sso|authenticate)[^<]*</title>",
    re.IGNORECASE,
)
HTML_FORM_RE = re.compile(r"<form\b", re.IGNORECASE)


@dataclasses.dataclass
class RoleSpec:
    name: str
    headers: dict[str, str] = dataclasses.field(default_factory=dict)
    is_anonymous: bool = False


@dataclasses.dataclass
class EndpointSpec:
    method: str
    url: str
    body: str = ""
    headers: dict[str, str] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class ResponseSnapshot:
    status: int
    body: bytes
    location: str = ""
    content_type: str = ""
    error: str = ""

    @property
    def body_len(self) -> int:
        return len(self.body)


class RateLimiter:
    def __init__(self, rps: float) -> None:
        self.min_interval = (1.0 / rps) if rps > 0 else 0.0
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        if self._last > 0:
            remaining = self.min_interval - (now - self._last)
            if remaining > 0:
                time.sleep(remaining)
        self._last = time.monotonic()


def compact_key(key: str) -> str:
    return re.sub(r"[-_\s]+", "", key).lower()


def parse_header_kv(raw: str) -> tuple[str, str]:
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError(f"invalid header (expected 'Name: value'): {raw!r}")
    if any(ch in raw for ch in ("\r", "\n")):
        raise ValueError(f"header must not contain CR/LF: {raw!r}")
    return name.strip(), value.strip()


def merge_headers(*groups: dict[str, str]) -> dict[str, str]:
    """Merge header dicts left-to-right; later dicts win case-insensitively."""
    out: dict[str, str] = {}
    for group in groups:
        for raw_k, raw_v in group.items():
            k = raw_k.strip()
            if not k:
                continue
            for existing in list(out.keys()):
                if existing.lower() == k.lower():
                    del out[existing]
                    break
            out[k] = str(raw_v)
    return out


def merge_cookie_header(headers: dict[str, str], cookies: dict[str, str]) -> dict[str, str]:
    if not cookies:
        return headers
    out = dict(headers)
    extra = "; ".join(f"{k}={v}" for k, v in cookies.items())
    existing_key = next((k for k in out if k.lower() == "cookie"), None)
    if existing_key:
        out[existing_key] = f"{out[existing_key].rstrip('; ')}; {extra}"
    else:
        out["Cookie"] = extra
    return out


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        k: ("<redacted>" if k.lower() in CREDENTIAL_HEADERS else v)
        for k, v in headers.items()
    }


def _expand_secret_variants(secret: str, out: set[str]) -> None:
    out.add(secret)
    q_strict = urllib.parse.quote(secret, safe="")
    q_plus = urllib.parse.quote_plus(secret)
    if q_strict != secret:
        out.add(q_strict)
    if q_plus != secret:
        out.add(q_plus)
    if "/" in secret:
        out.add(secret.replace("/", r"\/"))


def collect_role_secrets(roles: list[RoleSpec]) -> list[str]:
    raw_secrets: set[str] = set()
    for role in roles:
        for k, v in role.headers.items():
            kl = k.lower()
            if kl not in CREDENTIAL_HEADERS:
                continue
            val = v.strip()
            if len(val) >= 4:
                raw_secrets.add(val)
            if kl == "cookie":
                for pair in val.split(";"):
                    _, sep, cval = pair.partition("=")
                    cval = cval.strip()
                    if sep and len(cval) >= 6:
                        raw_secrets.add(cval)
            elif " " in val:
                _, _, tok = val.partition(" ")
                tok = tok.strip()
                if len(tok) >= 6:
                    raw_secrets.add(tok)
    expanded: set[str] = set()
    for s in raw_secrets:
        _expand_secret_variants(s, expanded)
    return sorted(expanded, key=len, reverse=True)


def redact_text(text: str, secrets: list[str]) -> str:
    out = text
    for secret in secrets:
        if "%" in secret:
            if re.search(re.escape(secret), out, flags=re.IGNORECASE):
                out = re.sub(re.escape(secret), lambda _: "<redacted>", out, flags=re.IGNORECASE)
        elif secret in out:
            out = out.replace(secret, "<redacted>")
    return out


def headers_for_role(
    common_headers: dict[str, str],
    ep_headers: dict[str, str],
    role: RoleSpec,
) -> dict[str, str]:
    merged = merge_headers(common_headers, ep_headers, role.headers)
    if role.is_anonymous:
        return {k: v for k, v in merged.items() if k.lower() not in CREDENTIAL_HEADERS}
    return merged


def normalize_host(host: str) -> str:
    h = host.strip().lower().strip("[]")
    return h


def is_host_allowed(url: str, allowed_patterns: list[str]) -> bool:
    parsed = urllib.parse.urlsplit(url)
    host = normalize_host(parsed.hostname or "")
    if not host or parsed.scheme not in ("http", "https"):
        return False
    for raw_pat in allowed_patterns:
        pat = normalize_host(raw_pat)
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[1:]  # keeps leading dot to block evil-example.com
            if host.endswith(suffix) and host != pat[2:]:
                return True
        elif host == pat:
            return True
    return False


def remove_volatile_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: remove_volatile_json(v)
            for k, v in value.items()
            if compact_key(str(k)) not in DYNAMIC_VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [remove_volatile_json(item) for item in value]
    return value


def maybe_gunzip(body: bytes) -> bytes:
    if len(body) >= 2 and body[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as gz:
                return gz.read(MAX_GUNZIP_BYTES)
        except (OSError, EOFError):
            return body
    return body


def canonical_body(body: bytes) -> str:
    trimmed = maybe_gunzip(body).strip()
    if not trimmed:
        return ""
    try:
        decoded = json.loads(trimmed)
    except (ValueError, UnicodeDecodeError):
        text = trimmed.decode("utf-8", errors="replace").lower()
        text = UUID_DYNAMIC_RE.sub("<uuid>", text)
        text = ISO_TIME_DYNAMIC_RE.sub("<time>", text)
        text = JWT_DYNAMIC_RE.sub("<jwt>", text)
        text = REQUEST_TOKEN_RE.sub("<dynamic>", text)
        return " ".join(text.split())
    cleaned = remove_volatile_json(decoded)
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def flatten_json_leaves(prefix: str, value: Any, out: dict[str, str]) -> None:
    if isinstance(value, dict):
        for k, child in value.items():
            ck = compact_key(str(k))
            if ck in DYNAMIC_VOLATILE_KEYS or ck in COMMON_BOILERPLATE_KEYS:
                continue
            nxt = f"{prefix}.{k}" if prefix else str(k)
            flatten_json_leaves(nxt, child, out)
    elif isinstance(value, list):
        for idx, child in enumerate(value):
            flatten_json_leaves(f"{prefix}[{idx}]", child, out)
    elif isinstance(value, str):
        stripped = value.strip()
        if prefix and len(stripped) >= 2:
            out[prefix] = f"s:{stripped}"
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if prefix:
            out[prefix] = f"n:{value}"


def is_generic_public_email(raw_val: str) -> bool:
    val = raw_val[2:] if raw_val.startswith("s:") else raw_val
    return bool(GENERIC_PUBLIC_EMAIL_RE.match(val.strip()))


def is_sensitive_json_key(dot_path: str, raw_val: str = "", include_bare_id: bool = True) -> bool:
    leaf = dot_path.rsplit(".", 1)[-1].split("[", 1)[0]
    ck = compact_key(leaf)
    if ck == "id":
        return include_bare_id
    if "email" in ck and raw_val and is_generic_public_email(raw_val):
        return False
    return any(part in ck for part in SENSITIVE_KEY_PARTS)


def has_pii_or_private_json_fields(body: bytes) -> bool:
    try:
        decoded = json.loads(maybe_gunzip(body).strip())
    except (ValueError, UnicodeDecodeError):
        return False
    leaves: dict[str, str] = {}
    flatten_json_leaves("", decoded, leaves)
    return any(is_sensitive_json_key(k, v, include_bare_id=False) for k, v in leaves.items())


def shared_json_fields(body_a: bytes, body_b: bytes) -> tuple[list[str], list[str]]:
    try:
        da = json.loads(maybe_gunzip(body_a).strip())
        db = json.loads(maybe_gunzip(body_b).strip())
    except (ValueError, UnicodeDecodeError):
        return [], []
    fa: dict[str, str] = {}
    fb: dict[str, str] = {}
    flatten_json_leaves("", da, fa)
    flatten_json_leaves("", db, fb)
    shared = sorted(k for k, v in fa.items() if fb.get(k) == v)
    sensitive = sorted(k for k in shared if is_sensitive_json_key(k, fa[k]))
    return shared, sensitive


def is_html_login_page(snap: ResponseSnapshot) -> bool:
    raw = maybe_gunzip(snap.body)[:16384]
    if not raw:
        return False
    text = raw.decode("utf-8", errors="replace")
    lower = text.lstrip().lower()
    is_html = "html" in snap.content_type.lower() or lower.startswith(("<!doctype html", "<html", "<head", "<body"))
    if not is_html:
        return False
    if HTML_LOGIN_INPUT_RE.search(text):
        return True
    if HTML_LOGIN_FORM_RE.search(text):
        return True
    if HTML_LOGIN_TITLE_RE.search(text) and HTML_FORM_RE.search(text):
        return True
    return False


def has_non_boilerplate_payload(obj: dict[str, Any]) -> bool:
    for k, v in obj.items():
        ck = compact_key(str(k))
        if ck in COMMON_BOILERPLATE_KEYS or ck in DYNAMIC_VOLATILE_KEYS or ck in SOFT_ERROR_META_KEYS:
            continue
        if v is None or v is False or v == "" or v == [] or v == {}:
            continue
        return True
    return False


def is_soft_error_json(body: bytes) -> tuple[bool, str]:
    trimmed = maybe_gunzip(body).strip()
    if not trimmed:
        return False, ""
    try:
        obj = json.loads(trimmed)
    except (ValueError, UnicodeDecodeError):
        return False, ""
    if not isinstance(obj, dict) or not obj:
        return False, ""
    data_val = obj.get("data")
    has_real_data = bool(data_val) if isinstance(data_val, (dict, list)) else (data_val not in (None, False, ""))
    if has_real_data or has_pii_or_private_json_fields(body):
        return False, ""
    errs = obj.get("errors")
    if isinstance(errs, list) and len(errs) > 0:
        return True, "errors[]"
    for bkey in ("ok", "success", "authorized", "authenticated", "allowed"):
        if obj.get(bkey) is False:
            return True, f"{bkey}=false"
    status_val = obj.get("status")
    if isinstance(status_val, str) and status_val.strip().lower() in SOFT_ERROR_STATUS_VALUES:
        return True, f"status={status_val.strip().lower()}"
    code_val = obj.get("code")
    if code_val in SOFT_ERROR_CODES or (isinstance(code_val, str) and code_val.strip().upper() in SOFT_ERROR_CODES):
        return True, f"code={code_val}"
    err_val = obj.get("error")
    has_err = (
        err_val is True
        or (isinstance(err_val, str) and bool(err_val.strip()))
        or (isinstance(err_val, dict) and bool(err_val))
        or (isinstance(err_val, list) and bool(err_val))
    )
    if has_err:
        if not has_non_boilerplate_payload(obj):
            return True, "error field present"
        if isinstance(err_val, str) and len(obj) <= 4 and AUTH_DENIAL_MSG_RE.search(err_val):
            return True, "error auth-denial"
    if len(obj) <= 4 and not has_non_boilerplate_payload(obj):
        for mkey in ("message", "detail", "reason", "msg"):
            mv = obj.get(mkey)
            if isinstance(mv, str) and AUTH_DENIAL_MSG_RE.search(mv):
                return True, f"{mkey} auth-denial"
    return False, ""


def infer_vuln_class(role: RoleSpec, method: str, path: str) -> str:
    if role.is_anonymous:
        return "auth-bypass"
    lp = path.lower()
    if any(seg in lp for seg in ("/admin", "/settings", "/roles", "/permissions")):
        return "bfla"
    if OBJECT_ID_PATH_RE.search(lp):
        return "bola"
    if "/users" in lp or method.upper() in MUTATING_METHODS:
        return "bfla"
    return "idor"


def classify_access(
    baseline: ResponseSnapshot | None,
    other: ResponseSnapshot,
    mut_pre: ResponseSnapshot | None = None,
    mut_post: ResponseSnapshot | None = None,
    method: str = "GET",
) -> dict[str, Any]:
    if other.error:
        return {"verdict": "REQUEST_ERROR", "broken": False, "confidence": 0.0, "note": other.error, "shared_fields": [], "sensitive_fields": []}
    if other.status in (401, 403):
        return {"verdict": "RESTRICTED", "broken": False, "confidence": 0.0, "note": "denied (401/403)", "shared_fields": [], "sensitive_fields": []}
    if 300 <= other.status < 400:
        loc = f" -> {other.location}" if other.location else ""
        if other.location and LOGIN_REDIRECT_RE.search(other.location):
            return {"verdict": "RESTRICTED_REDIRECT", "broken": False, "confidence": 0.0, "note": f"auth redirect {other.status}{loc}", "shared_fields": [], "sensitive_fields": []}
        return {"verdict": "VERIFY_REDIRECT", "broken": False, "confidence": 0.25, "note": f"non-auth redirect {other.status}{loc}", "shared_fields": [], "sensitive_fields": []}
    if 200 <= other.status < 300:
        if baseline is None or not (200 <= baseline.status < 300):
            return {"verdict": "VERIFY_BASELINE_NOT_2XX", "broken": False, "confidence": 0.5, "note": "2xx while baseline was non-2xx", "shared_fields": [], "sensitive_fields": []}
        base_login = is_html_login_page(baseline)
        other_login = is_html_login_page(other)
        if other_login and not base_login:
            return {"verdict": "RESTRICTED_LOGIN_PAGE", "broken": False, "confidence": 0.0, "note": "2xx HTML login page", "shared_fields": [], "sensitive_fields": []}
        if base_login and other_login:
            return {"verdict": "VERIFY_LOGIN_PAGE_2XX", "broken": False, "confidence": 0.0, "note": "both returned HTML login page (baseline session may be expired)", "shared_fields": [], "sensitive_fields": []}
        base_soft, base_soft_why = is_soft_error_json(baseline.body)
        other_soft, other_soft_why = is_soft_error_json(other.body)
        if other_soft and not base_soft:
            return {"verdict": "RESTRICTED_SOFT_ERROR", "broken": False, "confidence": 0.0, "note": f"soft-error 2xx ({other_soft_why})", "shared_fields": [], "sensitive_fields": []}
        if base_soft and other_soft:
            return {"verdict": "SOFT_ERROR_2XX", "broken": False, "confidence": 0.0, "note": f"both returned soft-error 2xx ({other_soft_why})", "shared_fields": [], "sensitive_fields": []}
        if base_soft and not other_soft:
            return {"verdict": "VERIFY_BASELINE_SOFT_ERROR", "broken": False, "confidence": 0.5, "note": f"2xx content while baseline returned soft-error ({base_soft_why})", "shared_fields": [], "sensitive_fields": []}
        ca = canonical_body(baseline.body)
        cb = canonical_body(other.body)
        if ca in EMPTY_CANONICAL_BODIES and cb in EMPTY_CANONICAL_BODIES:
            if mut_pre is not None and mut_post is not None and method.upper() in MUTATING_METHODS:
                return _classify_mutation_effect(mut_pre, mut_post, method)
            return {"verdict": "VERIFY_EMPTY_2XX", "broken": False, "confidence": 0.45, "note": "both returned empty 2xx body", "shared_fields": [], "sensitive_fields": []}
        if ca == cb:
            if mut_pre is not None and method.upper() in MUTATING_METHODS:
                return _classify_mutation_effect(mut_pre, mut_post, method)
            return {"verdict": "LIKELY_BROKEN", "broken": True, "confidence": 0.85, "note": "canonical body matches baseline", "shared_fields": [], "sensitive_fields": []}
        shared, sensitive = shared_json_fields(baseline.body, other.body)
        if sensitive:
            return {
                "verdict": "PARTIAL_OVERLAP_SENSITIVE",
                "broken": False,
                "confidence": 0.6,
                "note": f"shared sensitive/id fields: {', '.join(sensitive[:12])}",
                "shared_fields": shared[:25],
                "sensitive_fields": sensitive[:25],
            }
        if shared:
            return {
                "verdict": "PARTIAL_OVERLAP",
                "broken": False,
                "confidence": 0.35,
                "note": f"shared fields: {', '.join(shared[:12])}",
                "shared_fields": shared[:25],
                "sensitive_fields": [],
            }
        return {"verdict": "OWN_CONTENT", "broken": False, "confidence": 0.0, "note": "2xx with distinct content", "shared_fields": [], "sensitive_fields": []}
    return {"verdict": "OTHER_STATUS", "broken": False, "confidence": 0.0, "note": f"status {other.status}", "shared_fields": [], "sensitive_fields": []}


def _classify_mutation_effect(
    mut_pre: ResponseSnapshot,
    mut_post: ResponseSnapshot | None,
    method: str,
) -> dict[str, Any]:
    if mut_post is None or mut_post.error:
        return {"verdict": "VERIFY_MUTATION_UNCHECKED", "broken": False, "confidence": 0.3, "note": "could not re-check GET state", "shared_fields": [], "sensitive_fields": []}
    if method.upper() == "DELETE" and 200 <= mut_pre.status < 300 and mut_post.status in (404, 410):
        return {"verdict": "LIKELY_BROKEN", "broken": True, "confidence": 0.95, "note": "DELETE changed GET state from 2xx to 404/410", "shared_fields": [], "sensitive_fields": []}
    if 200 <= mut_pre.status < 300 and 200 <= mut_post.status < 300:
        if canonical_body(mut_pre.body) != canonical_body(mut_post.body):
            return {"verdict": "LIKELY_BROKEN", "broken": True, "confidence": 0.95, "note": "mutation changed authorized GET state", "shared_fields": [], "sensitive_fields": []}
        return {"verdict": "SOFT_DENIED_NO_STATE_CHANGE", "broken": False, "confidence": 0.0, "note": "2xx mutation did not alter GET state", "shared_fields": [], "sensitive_fields": []}
    return {"verdict": "VERIFY_MUTATION_STATE", "broken": False, "confidence": 0.3, "note": f"GET state {mut_pre.status}->{mut_post.status}", "shared_fields": [], "sensitive_fields": []}


def load_roles_and_config(args: argparse.Namespace) -> tuple[list[RoleSpec], str | None, dict[str, str], list[str]]:
    roles: list[RoleSpec] = []
    baseline_role: str | None = args.baseline_role
    common_headers: dict[str, str] = {}
    allowed_hosts: list[str] = list(args.allow_host or [])

    if args.config:
        data = json.loads(Path(args.config).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("config JSON must be an object")
        for k, v in (data.get("common_headers") or {}).items():
            common_headers[str(k)] = str(v)
        allowed_hosts.extend(str(h) for h in (data.get("allow_hosts") or []))
        if not baseline_role and data.get("baseline_role"):
            baseline_role = str(data["baseline_role"])
        for entry in data.get("roles") or []:
            name = str(entry["name"]).strip()
            hdrs = {str(k): str(v) for k, v in (entry.get("headers") or {}).items()}
            cookies = {str(k): str(v) for k, v in (entry.get("cookies") or {}).items()}
            hdrs = merge_cookie_header(hdrs, cookies)
            roles.append(RoleSpec(name=name, headers=hdrs, is_anonymous=bool(entry.get("anonymous", False))))
        include_anon = bool(data.get("include_anonymous", True))
    else:
        include_anon = not args.no_anon

    for raw in args.header or []:
        k, v = parse_header_kv(raw)
        common_headers = merge_headers(common_headers, {k: v})

    bad_common = sorted(k for k in common_headers if k.lower() in CREDENTIAL_HEADERS)
    if bad_common:
        raise ValueError(
            f"common_headers/--header must not contain credential header(s) {bad_common}; "
            "define credentials per role so they cannot leak across roles"
        )

    if args.role_a_header:
        hdrs: dict[str, str] = {}
        for raw in args.role_a_header:
            k, v = parse_header_kv(raw)
            hdrs = merge_headers(hdrs, {k: v})
        roles.append(RoleSpec(name="role-a", headers=hdrs))
    if args.role_b_header:
        hdrs = {}
        for raw in args.role_b_header:
            k, v = parse_header_kv(raw)
            hdrs = merge_headers(hdrs, {k: v})
        roles.append(RoleSpec(name="role-b", headers=hdrs))

    if include_anon and not any(r.is_anonymous for r in roles):
        roles.append(RoleSpec(name="anonymous", headers={}, is_anonymous=True))

    if not allowed_hosts and args.base_url:
        host = urllib.parse.urlsplit(args.base_url).hostname
        if host:
            allowed_hosts.append(host)

    # Deduplicate identical roles (preserving first occurrence)
    deduped: list[RoleSpec] = []
    seen_fp: set[str] = set()
    for r in roles:
        fp = "<anon>" if not r.headers else "\n".join(
            f"{k.lower()}={v}" for k, v in sorted(r.headers.items(), key=lambda kv: kv[0].lower())
        )
        if fp in seen_fp:
            continue
        seen_fp.add(fp)
        deduped.append(r)

    return deduped, baseline_role, common_headers, allowed_hosts


def resolve_url(raw: str, base_url: str | None) -> str:
    s = raw.strip()
    if s.startswith(("http://", "https://")):
        return s
    if not base_url:
        raise ValueError(f"relative endpoint {raw!r} requires --base-url")
    return urllib.parse.urljoin(base_url.rstrip("/") + "/", s.lstrip("/"))


def load_endpoints(args: argparse.Namespace, allowed_hosts: list[str]) -> tuple[list[EndpointSpec], int]:
    endpoints: list[EndpointSpec] = []
    skipped_oos = 0
    seen: set[tuple[str, str, str, str, tuple[str, ...]]] = set()

    def add_ep(ep: EndpointSpec) -> None:
        nonlocal skipped_oos
        if not is_host_allowed(ep.url, allowed_hosts):
            skipped_oos += 1
            return
        parsed = urllib.parse.urlsplit(ep.url)
        qkeys = tuple(sorted(urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys()))
        dedup_key = (ep.method.upper(), parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, qkeys)
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        endpoints.append(EndpointSpec(method=ep.method.upper(), url=ep.url, body=ep.body, headers=ep.headers))

    for raw_url in args.url or []:
        add_ep(EndpointSpec(method="GET", url=resolve_url(raw_url, args.base_url)))

    if args.endpoints:
        for line in Path(args.endpoints).read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(None, 2)
            if parts[0].upper() in HTTP_METHODS and len(parts) >= 2:
                method = parts[0].upper()
                url = resolve_url(parts[1], args.base_url)
                body = parts[2] if len(parts) > 2 else ""
            else:
                method = "GET"
                url = resolve_url(parts[0], args.base_url)
                body = ""
            add_ep(EndpointSpec(method=method, url=url, body=body))

    if args.har:
        har = json.loads(Path(args.har).read_text(encoding="utf-8"))
        entries = ((har.get("log") or {}).get("entries")) or []
        for entry in entries:
            req = entry.get("request") or {}
            method = str(req.get("method") or "GET").upper()
            url = str(req.get("url") or "").strip()
            if not url or method == "OPTIONS":
                continue
            path_lower = urllib.parse.urlsplit(url).path.lower()
            if any(path_lower.endswith(ext) for ext in STATIC_EXTENSIONS):
                continue
            post_data = req.get("postData") or {}
            body = str(post_data.get("text") or "") if method in MUTATING_METHODS else ""
            ep_hdrs: dict[str, str] = {}
            for h in req.get("headers") or []:
                hn = str(h.get("name") or "").strip()
                hv = str(h.get("value") or "")
                if hn.lower() in ("content-type", "accept") and not hn.startswith(":"):
                    ep_hdrs[hn] = hv
            add_ep(EndpointSpec(method=method, url=url, body=body, headers=ep_hdrs))

    return endpoints, skipped_oos


def send_once(
    session: requests.Session,
    ep: EndpointSpec,
    headers: dict[str, str],
    timeout: float,
    verify_tls: bool,
    limiter: RateLimiter,
    method_override: str | None = None,
) -> ResponseSnapshot:
    limiter.wait()
    session.cookies.clear()
    method = (method_override or ep.method).upper()
    try:
        resp = session.request(
            method=method,
            url=ep.url,
            headers=headers,
            data=(ep.body.encode("utf-8") if ep.body and method in MUTATING_METHODS else None),
            allow_redirects=False,
            timeout=timeout,
            verify=verify_tls,
        )
        return ResponseSnapshot(
            status=resp.status_code,
            body=resp.content or b"",
            location=resp.headers.get("Location", ""),
            content_type=resp.headers.get("Content-Type", ""),
        )
    except requests.RequestException as exc:
        return ResponseSnapshot(status=0, body=b"", error=str(exc))


def run_diff(
    endpoints: list[EndpointSpec],
    roles: list[RoleSpec],
    baseline_role_name: str | None,
    common_headers: dict[str, str],
    *,
    rps: float,
    timeout: float,
    verify_tls: bool,
    allow_mutating: bool,
    proxy: str | None,
    trust_env: bool,
) -> dict[str, Any]:
    if len(roles) < 2:
        raise ValueError("need at least 2 distinct identities to compare")

    baseline_idx = 0
    if baseline_role_name:
        matches = [i for i, r in enumerate(roles) if r.name == baseline_role_name]
        if not matches:
            raise ValueError(f"baseline role {baseline_role_name!r} not found in {[r.name for r in roles]}")
        baseline_idx = matches[0]
    else:
        for i, r in enumerate(roles):
            if not r.is_anonymous:
                baseline_idx = i
                break

    sessions: dict[str, requests.Session] = {}
    for r in roles:
        s = requests.Session()
        s.trust_env = trust_env
        if proxy:
            s.proxies = {"http": proxy, "https": proxy}
        sessions[r.name] = s

    limiter = RateLimiter(rps)
    secrets = collect_role_secrets(roles)
    results: list[dict[str, Any]] = []
    skipped_mutating = 0
    findings: list[dict[str, Any]] = []

    try:
        for ep in endpoints:
            is_mutating = ep.method in MUTATING_METHODS
            if is_mutating and not allow_mutating:
                skipped_mutating += 1
                results.append({
                    "method": ep.method,
                    "url": ep.url,
                    "skipped": "mutating method disabled (pass --allow-mutating to enable)",
                    "comparisons": [],
                })
                continue

            # For mutating methods run lowest-privilege (reverse) order so the
            # baseline role does not alter/delete the target object before lower
            # roles are tested.
            exec_indices = list(range(len(roles)))
            if is_mutating:
                exec_indices = [i for i in reversed(exec_indices) if i != baseline_idx] + [baseline_idx]

            baseline_role = roles[baseline_idx]
            baseline_headers = headers_for_role(common_headers, ep.headers, baseline_role)
            current_state: ResponseSnapshot | None = None
            if is_mutating:
                current_state = send_once(
                    sessions[baseline_role.name], ep, baseline_headers, timeout, verify_tls, limiter, method_override="GET"
                )

            snapshots: dict[int, ResponseSnapshot] = {}
            mut_pairs: dict[int, tuple[ResponseSnapshot | None, ResponseSnapshot | None]] = {}

            for idx in exec_indices:
                role = roles[idx]
                merged = headers_for_role(common_headers, ep.headers, role)
                snap = send_once(sessions[role.name], ep, merged, timeout, verify_tls, limiter)
                snapshots[idx] = snap
                if is_mutating and not snap.error and 200 <= snap.status < 400 and current_state is not None:
                    post = send_once(
                        sessions[baseline_role.name], ep, baseline_headers, timeout, verify_tls, limiter, method_override="GET"
                    )
                    mut_pairs[idx] = (current_state, post)
                    if not post.error:
                        current_state = post

            base_snap = snapshots[baseline_idx]
            parsed_path = urllib.parse.urlsplit(ep.url).path
            raw_verdicts: dict[int, dict[str, Any]] = {}
            for idx, role in enumerate(roles):
                if idx == baseline_idx:
                    continue
                mut_pre, mut_post = mut_pairs.get(idx, (None, None))
                raw_verdicts[idx] = classify_access(base_snap, snapshots[idx], mut_pre, mut_post, ep.method)

            anon_idx = next((i for i, r in enumerate(roles) if r.is_anonymous and i != baseline_idx), None)
            if anon_idx is not None and raw_verdicts[anon_idx]["verdict"] == "LIKELY_BROKEN" and not is_mutating:
                is_public_candidate = (
                    bool(PUBLIC_PATH_RE.search(parsed_path))
                    and not bool(OBJECT_ID_PATH_RE.search(parsed_path))
                    and not has_pii_or_private_json_fields(base_snap.body)
                )
                for idx, v in raw_verdicts.items():
                    if v["verdict"] != "LIKELY_BROKEN":
                        continue
                    if is_public_candidate:
                        v["verdict"] = "LIKELY_PUBLIC"
                        v["broken"] = False
                        v["confidence"] = 0.0
                        v["note"] = "anonymous also received identical 2xx on public-like path (no PII/private fields)"
                    else:
                        v["note"] += " [also accessible anonymously — confirm if intentionally public]"

            comparisons: list[dict[str, Any]] = []
            for idx, role in enumerate(roles):
                if idx == baseline_idx:
                    continue
                verdict = raw_verdicts[idx]
                vuln_class = infer_vuln_class(role, ep.method, parsed_path) if verdict["broken"] else ""
                row = {
                    "role": role.name,
                    "status": snapshots[idx].status,
                    "bytes": snapshots[idx].body_len,
                    "verdict": verdict["verdict"],
                    "broken": verdict["broken"],
                    "confidence": verdict["confidence"],
                    "vuln_class": vuln_class,
                    "note": redact_text(verdict["note"], secrets),
                    "shared_fields": verdict["shared_fields"],
                    "sensitive_fields": verdict["sensitive_fields"],
                    "request_headers_redacted": redact_headers(headers_for_role(common_headers, ep.headers, role)),
                    "body_preview": redact_text(
                        snapshots[idx].body[:4096].decode("utf-8", errors="replace"),
                        secrets,
                    )[:512],
                }
                comparisons.append(row)
                if verdict["broken"] or verdict["verdict"] == "PARTIAL_OVERLAP_SENSITIVE":
                    findings.append({
                        "method": ep.method,
                        "url": ep.url,
                        "baseline_role": baseline_role.name,
                        "baseline_status": base_snap.status,
                        "baseline_bytes": base_snap.body_len,
                        **row,
                    })

            results.append({
                "method": ep.method,
                "url": ep.url,
                "baseline_role": baseline_role.name,
                "baseline_status": base_snap.status,
                "baseline_bytes": base_snap.body_len,
                "baseline_headers_redacted": redact_headers(baseline_headers),
                "comparisons": comparisons,
            })
    finally:
        for s in sessions.values():
            s.close()

    likely_broken = sum(1 for f in findings if f["broken"])
    partial_sensitive = sum(1 for f in findings if not f["broken"])
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "redacted_headers": True,
        "summary": {
            "endpoints_tested": len(endpoints) - skipped_mutating,
            "endpoints_skipped_mutating": skipped_mutating,
            "roles": [r.name for r in roles],
            "likely_broken": likely_broken,
            "partial_overlap_sensitive": partial_sensitive,
        },
        "findings": findings,
        "results": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    def esc(val: Any) -> str:
        return str(val).replace("|", "\\|").replace("\n", " ")

    sm = report["summary"]
    lines = [
        "# Authorization Differential Report",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Endpoints tested: **{sm['endpoints_tested']}** (skipped mutating: **{sm['endpoints_skipped_mutating']}**)",
        f"- Roles: {', '.join(f'`{r}`' for r in sm['roles'])}",
        f"- Likely broken: **{sm['likely_broken']}** | Partial sensitive overlap: **{sm['partial_overlap_sensitive']}**",
        "- Credential headers redacted: **yes**",
        "",
    ]
    if not report["findings"]:
        lines.append("No high-signal broken access control or sensitive partial overlap detected.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "| Method | Endpoint | Role | Baseline | Role Resp | Verdict | Class | Note |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for f in report["findings"]:
        lines.append(
            f"| {esc(f['method'])} | `{esc(f['url'])}` | `{esc(f['role'])}` "
            f"| {f['baseline_status']} ({f['baseline_bytes']}B) "
            f"| {f['status']} ({f['bytes']}B) | `{esc(f['verdict'])}` "
            f"| `{esc(f['vuln_class'] or '-')}` | {esc(f['note'])} |"
        )
    return "\n".join(lines) + "\n"


def sample_config_json() -> str:
    return json.dumps({
        "allow_hosts": ["api.example.com", "*.example.com"],
        "baseline_role": "owner-a",
        "include_anonymous": True,
        "common_headers": {
            "X-Bug-Bounty": "your-handle"
        },
        "roles": [
            {
                "name": "owner-a",
                "headers": {"Authorization": "Bearer REPLACE_TOKEN_A"},
                "cookies": {}
            },
            {
                "name": "user-b",
                "headers": {"Authorization": "Bearer REPLACE_TOKEN_B"},
                "cookies": {}
            },
            {
                "name": "readonly-c",
                "headers": {"Authorization": "Bearer REPLACE_TOKEN_C"},
                "cookies": {}
            }
        ]
    }, indent=2) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Batch multi-role authorization differential checker.")
    p.add_argument("--config", help="JSON config file with roles, allow_hosts, and common_headers.")
    p.add_argument("--print-sample-config", action="store_true", help="Print example roles JSON config and exit.")
    p.add_argument("--url", action="append", help="Endpoint URL to test (repeatable).")
    p.add_argument("--endpoints", help="Path to text file with endpoints (one per line; supports METHOD URL [BODY]).")
    p.add_argument("--har", help="Path to HAR file to extract in-scope API endpoints from.")
    p.add_argument("--base-url", help="Base URL for relative paths and default allow_host.")
    p.add_argument("--allow-host", action="append", help="Allowed host or wildcard *.example.com (repeatable).")
    p.add_argument("--header", action="append", help="Common header 'Name: value' sent on all roles (repeatable).")
    p.add_argument("--role-a-header", action="append", help="Quick inline header for role-a (repeatable).")
    p.add_argument("--role-b-header", action="append", help="Quick inline header for role-b (repeatable).")
    p.add_argument("--baseline-role", help="Name of baseline authorized role.")
    p.add_argument("--no-anon", action="store_true", help="Skip anonymous role when not using --config.")
    p.add_argument("--rps", type=float, default=3.0, help="Max requests per second (default: 3.0; 0 disables).")
    p.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds (default: 15).")
    p.add_argument("--proxy", help="HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080).")
    p.add_argument("--trust-env", action="store_true", help="Honor HTTP_PROXY/HTTPS_PROXY environment vars.")
    p.add_argument("--insecure", action="store_true", help="Disable TLS verification (for local labs/Burp CA).")
    p.add_argument("--allow-mutating", action="store_true", help="Allow POST/PUT/PATCH/DELETE (skipped by default).")
    p.add_argument("--out", help="Write redacted JSON report to this path.")
    p.add_argument("--out-md", help="Write redacted Markdown summary to this path.")
    p.add_argument("--fail-on-finding", action="store_true", help="Exit 2 if any LIKELY_BROKEN finding is detected.")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.print_sample_config:
        sys.stdout.write(sample_config_json())
        return 0

    if not (args.url or args.endpoints or args.har):
        parser.error("provide at least one of --url, --endpoints, or --har")

    roles, baseline_role, common_headers, allowed_hosts = load_roles_and_config(args)
    if not allowed_hosts:
        parser.error("refusing to run without explicit scope: pass --allow-host or --base-url (or allow_hosts in --config)")

    if args.insecure:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    endpoints, skipped_oos = load_endpoints(args, allowed_hosts)
    if not endpoints:
        print(f"No in-scope endpoints to test (skipped out-of-scope: {skipped_oos}).")
        return 0

    report = run_diff(
        endpoints,
        roles,
        baseline_role,
        common_headers,
        rps=max(0.0, args.rps),
        timeout=args.timeout,
        verify_tls=not args.insecure,
        allow_mutating=args.allow_mutating,
        proxy=args.proxy,
        trust_env=args.trust_env,
    )
    report["summary"]["endpoints_skipped_out_of_scope"] = skipped_oos

    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        Path(args.out_md).write_text(render_markdown(report), encoding="utf-8")

    sm = report["summary"]
    print(
        f"Tested {sm['endpoints_tested']} endpoint(s) across {len(sm['roles'])} role(s) "
        f"[skipped mutating={sm['endpoints_skipped_mutating']}, out-of-scope={skipped_oos}]"
    )
    for f in report["findings"]:
        tag = f["vuln_class"] or "manual-verify"
        print(
            f"  [{f['verdict']}] ({tag}) {f['method']} {f['url']} | role={f['role']} "
            f"| base={f['baseline_status']}/{f['baseline_bytes']}B vs role={f['status']}/{f['bytes']}B | {f['note']}"
        )
    if not report["findings"]:
        print("  No likely-broken or sensitive partial-overlap findings.")

    if args.fail_on_finding and sm["likely_broken"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
