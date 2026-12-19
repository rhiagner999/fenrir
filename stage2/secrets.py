"""Secret detection and masking.

Two different jobs, deliberately in one place:

  * capture - a scan stores what it actually found. If a .env is readable, the
    owner's own report shows the real value, because that is the only way he can
    tell a live key from a placeholder. Nothing is masked on the way in.
  * share - the public report link is a different audience, so the mask is
    applied on the way OUT: every string, at every depth, in dicts and in lists,
    before anything is written to a response.

`mask_text` knows what a secret looks like; `_deep` walks the whole snapshot so a
value cannot hide inside a nested list that the top level never looked at.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

# value shapes that are worth hiding in a public view
PATTERNS = [
    ("env", re.compile(r"(?im)^([A-Za-z_][A-Za-z0-9_]{2,40})\s*=\s*(\S.*)$")),
    ("google", re.compile(r"AIza[0-9A-Za-z_\-]{35,}")),
    ("aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe", re.compile(r"\b[sr]k_(?:live|test)_[0-9a-zA-Z_]{6,}\b")),
    ("github", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("slack", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{6,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,4000}?-----END [A-Z ]*PRIVATE KEY-----")),
    ("cookie", re.compile(r"(?im)^(set-cookie|cookie)\s*:\s*(.+)$")),
]

# an .env line keeps its key name in public: the shape is the proof, the value is not
_ENV_KEEP = re.compile(
    r"(?i)(pass|secret|token|key|dsn|database_url|conn|auth|credential|salt|private|user|"
    r"stripe|api|aws|gcp|google|firebase|sendgrid|twilio|smtp|jwt|session|cookie|sign|"
    r"encrypt|webhook|access|refresh|client)")

# a field whose NAME says it carries a credential is redacted whole, at any depth.
# "key" alone is deliberately not here: findings use it for their own id.
_DEEP_SENSITIVE_KEY = re.compile(
    r"(?i)^(set-cookie|cookie|authorization|proxy-authorization|x-api-key|api-key|apikey|"
    r"x-auth-token|x-fenrir-key|x-mirsad-key|auth|token|access_token|refresh_token|id_token|secret|"
    r"client_secret|password|passwd|passphrase|session|sessionid|session_id|bearer|"
    r"credential|credentials|private_key|dsn|connection_string)$")


def mask_text(text: str) -> str:
    """Hide every value that looks like a credential. Never touches key names."""
    if not text:
        return text
    out = str(text)

    def _env(m):
        key, value = m.group(1), m.group(2).strip()
        if not value or value.startswith("***"):
            return m.group(0)
        if _ENV_KEEP.search(key):
            return "%s=***REDACTED***" % key
        if value.startswith(("sk_", "rk_", "pk_live_", "ghp_", "gho_", "ghu_",
                             "xox", "AIza", "AKIA", "eyJ")):
            return "%s=***REDACTED***" % key
        if value.startswith(("http://", "https://")):
            return m.group(0)
        if len(value) >= 24 and " " not in value:
            return "%s=<%d chars>" % (key, len(value))
        return m.group(0)

    # token shapes first, so an AIza... value is caught before the env pass
    for name, pattern in PATTERNS:
        if name in ("env", "cookie"):
            continue
        out = pattern.sub("***REDACTED***", out)
    for name, pattern in PATTERNS:
        if name == "env":
            out = pattern.sub(_env, out)
        elif name == "cookie":
            out = pattern.sub(lambda m: "%s: ***" % m.group(1), out)
    return out


# an opaque token: no spaces, long, and mixing letters with digits. Inside meta
# (scanner plumbing: header chains, banners, service data) anything that shape is
# treated as a credential even when its field name says nothing.
_OPAQUE = re.compile(r"^[A-Za-z0-9_\-\.=+/:]{12,}$")


def _looks_opaque(value: str) -> bool:
    if " " in value or value.startswith(("http://", "https://")):
        return False
    if not _OPAQUE.match(value):
        return False
    return any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


def _deep(value: Any, key: str = "", in_meta: bool = False) -> Any:
    """Walk everything: dicts, lists, tuples, nested to any depth."""
    if isinstance(value, str):
        if key and _DEEP_SENSITIVE_KEY.match(key.strip()):
            return "***REDACTED***"
        masked = mask_text(value)
        if in_meta and masked == value and _looks_opaque(value):
            return "***REDACTED***"
        return masked
    if isinstance(value, dict):
        child_meta = in_meta or key == "meta"
        return {k: _deep(v, str(k), child_meta) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_deep(v, key, in_meta) for v in value]
    if isinstance(value, set):
        return [_deep(v, key, in_meta) for v in value]
    return value


def mask_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [_deep(f) for f in (findings or [])]


def mask_snapshot(snap: Dict[str, Any]) -> Dict[str, Any]:
    """The whole scan, safe for a public link: every string, every depth."""
    return _deep(snap or {})
