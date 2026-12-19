"""Optional authenticated scan: the owner hands the scanner a session.

Two ways in, both supplied by the site owner:
  * cookie mode - he pastes a Cookie header value from his own logged-in browser.
  * form mode  - he gives the login URL plus a username and password, and we post
    the form once, exactly like a browser would.

Rules:
  * one login attempt, never a retry loop (a wrong password must not turn into a
    lockout or a brute force);
  * the login POST only ever goes to the scanned host, through the same guard
    the rest of the scan uses;
  * credentials live in memory for the length of the scan. They are not written
    to the scan record, not put in meta, not logged, and not in the report. The
    public summary says only which mode was used and whether it worked.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlencode, urljoin, urlsplit

from .model import Scope
from .webclient import BudgetExhausted, Client, OutOfScope

_FORM = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
_INPUT = re.compile(r"<input\b([^>]*)>", re.I)
_ATTR = re.compile(r"""(\w+)\s*=\s*["']([^"']*)["']""", re.I)


@dataclass
class AuthSpec:
    mode: str = "none"            # none | cookie | form
    cookie: str = ""
    login_url: str = ""
    username: str = ""
    password: str = ""
    user_field: str = ""
    pass_field: str = ""
    success_marker: str = ""
    extra: Dict[str, str] = field(default_factory=dict)

    def public(self) -> dict:
        """What may be stored and shown. No secrets, ever."""
        return {"mode": self.mode or "none"}


def _attrs(tag: str) -> Dict[str, str]:
    return {k.lower(): v for k, v in _ATTR.findall(tag)}


def find_login_fields(page: str) -> Tuple[str, str]:
    """Guess the username and password field names from the login page itself."""
    user_field = pass_field = ""
    for form in _FORM.findall(page or ""):
        inputs = [_attrs(m.group(1)) for m in _INPUT.finditer(form)]
        pw = [i for i in inputs if (i.get("type", "").lower() == "password")]
        if not pw:
            continue
        pass_field = pw[0].get("name") or pw[0].get("id") or ""
        for i in inputs:
            t = (i.get("type") or "text").lower()
            n = i.get("name") or i.get("id") or ""
            if not n or n == pass_field:
                continue
            if t in ("text", "email", "tel") or "user" in n.lower() or "email" in n.lower():
                user_field = n
                break
        if pass_field:
            break
    return user_field, pass_field


def _parse_cookie_header(raw: str) -> Dict[str, str]:
    jar: Dict[str, str] = {}
    for part in (raw or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k:
            jar[k] = v
    return jar


def _looks_logged_out(resp) -> bool:
    body = (resp.text or "")[:20000].lower()
    if resp.status in (401, 403):
        return True
    has_pw = 'type="password"' in body or "type='password'" in body
    login_words = ("تسجيل الدخول", "log in", "login", "sign in")
    return has_pw and any(w in body for w in login_words)


def apply(client: Client, scope: Scope, spec: AuthSpec, log=None) -> dict:
    """Put the session on the client. Returns a public, secret-free result."""
    result = {"mode": spec.mode or "none", "ok": False, "cookies": 0, "note": "", "landing": ""}
    if not spec or spec.mode in ("", "none"):
        return result

    if spec.mode == "cookie":
        jar = _parse_cookie_header(spec.cookie)
        if not jar:
            result["note"] = "الكوكي اللي اتبعت مش بصيغة name=value."
            return result
        client.cookies.update(jar)
        result["cookies"] = len(client.cookies)
        try:
            r = client.get("/", follow_redirects=2)
        except (BudgetExhausted, OutOfScope):
            return result
        if _looks_logged_out(r):
            result["note"] = "الكوكي اتبعت بس الموقع لسه بيرجع صفحة الدخول — يمكن الكوكي انتهت."
            return result
        result["ok"] = True
        result["note"] = "الجلسة اتقبلت."
        result["landing"] = r.url or ""
        if log:
            log("stage2", "الجلسة: كوكي (%d كوكي) · الصفحة الرئيسية %d" % (
                len(client.cookies), r.status))
        return result

    if spec.mode == "form":
        login_url = spec.login_url.strip()
        if not login_url:
            login_url = scope.base_url.rstrip("/") + "/login"
        elif login_url.startswith("/"):
            login_url = scope.base_url.rstrip("/") + login_url
        if not spec.username or not spec.password:
            result["note"] = "ناقص اسم المستخدم أو كلمة السر."
            return result
        try:
            page = client.get(login_url, follow_redirects=2)
        except (BudgetExhausted, OutOfScope):
            result["note"] = "مش قادر أفتح صفحة الدخول."
            return result
        user_field, pass_field = find_login_fields(page.text)
        user_field = spec.user_field or user_field or "username"
        pass_field = spec.pass_field or pass_field or "password"

        fields = dict(spec.extra or {})
        fields[user_field] = spec.username
        fields[pass_field] = spec.password
        body = urlencode(fields).encode("utf-8")
        try:
            # exactly one attempt; no retry, so a wrong password cannot lock him out
            r = client.request("POST", login_url, body=body,
                               headers={"Content-Type": "application/x-www-form-urlencoded"},
                               follow_redirects=3)
        except (BudgetExhausted, OutOfScope):
            result["note"] = "الدخول ماحصلش (الحاجز أو الميزانية)."
            return result

        result["cookies"] = len(client.cookies)
        if log:
            log("stage2", "الجلسة: POST %s -> %d · %d كوكي · حقول: %s/%s" % (
                urlsplit(login_url).path, r.status, len(client.cookies),
                user_field, pass_field))

        if _looks_logged_out(r) or (not client.cookies and r.status >= 400):
            result["note"] = "الدخول فشل — الموقع رجّع صفحة الدخول تاني. اتأكد من البيانات."
            return result
        result["ok"] = True
        result["note"] = "الدخول نجح."
        result["landing"] = r.url or ""
        return result

    result["note"] = "طريقة دخول غير معروفة."
    return result


def redact(text: str, spec: AuthSpec) -> str:
    """Belt and braces: strip any credential that somehow reaches evidence."""
    if not spec:
        return text
    for secret in (spec.password, spec.cookie, spec.username):
        if secret and len(secret) >= 3:
            text = text.replace(secret, "***")
    return text


def redact_finding(finding, spec: AuthSpec):
    """Run the credential scrub over every text field of a Finding."""
    if not spec:
        return finding
    finding.evidence = redact(finding.evidence or "", spec)
    finding.what_ar = redact(finding.what_ar or "", spec)
    finding.why_ar = redact(finding.why_ar or "", spec)
    finding.title_ar = redact(finding.title_ar or "", spec)
    return finding
