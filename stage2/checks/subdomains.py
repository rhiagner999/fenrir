"""Subdomain discovery for the target's own domain.

Two passive sources, no scanning of anything that has not been authorised:

  * certificate transparency (crt.sh) - names that were ever put in a
    certificate for the domain. One HTTPS GET to a public log, not to the target.
  * a short DNS guess list for the names that matter on almost every site
    (www, api, admin, staging, mail...). These are DNS lookups only.

Every name that comes back is then put through the same guard as the target:
it must be the domain or a subdomain of a listed target, and it must not resolve
to a private, loopback or reserved address. Only names that pass are probed, one
request each, and only to see whether something is there.
"""

from __future__ import annotations

import json
import socket
import ssl
import urllib.request
from typing import Dict, List, Set

from ..model import Finding, Scope
from ..webclient import BudgetExhausted, Client, OutOfScope

COMMON = [
    "www", "api", "app", "admin", "staging", "stage", "dev", "test", "beta",
    "portal", "dashboard", "mail", "webmail", "smtp", "ftp", "vpn", "cdn",
    "static", "assets", "media", "img", "docs", "status", "monitor", "grafana",
    "git", "gitlab", "ci", "jenkins", "db", "sql", "backup", "old", "new",
    "m", "mobile", "auth", "login", "sso", "shop", "store", "blog", "support",
]

MAX_NAMES = 28


def _hackertarget(domain: str, timeout: float = 10.0) -> Set[str]:
    """Free public host-search API. Fast, no key, rate limited per IP."""
    url = "https://api.hackertarget.com/hostsearch/?q=" + domain
    out: Set[str] = set()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Fenrir/1.1 (owner scan)"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read(200_000).decode("utf-8", "replace")
    except Exception:
        return out
    for line in text.splitlines():
        if "," not in line:
            continue
        name = line.split(",", 1)[0].strip().lower()
        if name.endswith("." + domain) or name == domain:
            out.add(name)
    return out


def _crtsh(domain: str, timeout: float = 8.0) -> Set[str]:
    url = "https://crt.sh/?q=%25." + domain + "&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "Fenrir/1.1 (owner scan)"})
    out: Set[str] = set()
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read(3_000_000)
        data = json.loads(raw.decode("utf-8", "replace") or "[]")
        for row in data if isinstance(data, list) else []:
            for name in str(row.get("name_value") or "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith("." + domain) or name == domain:
                    out.add(name)
    except Exception:
        return out
    return out


def _resolves(name: str) -> bool:
    try:
        socket.getaddrinfo(name, None)
        return True
    except Exception:
        return False


def run(scope: Scope, client: Client, domain: str, log=None) -> List[Finding]:
    findings: List[Finding] = []
    names: Set[str] = set()

    ht = _hackertarget(domain)
    if log:
        log("stage2", "hostsearch: %d اسم لـ %s" % (len(ht), domain))
    names |= ht
    if len(names) < 5:
        ct = _crtsh(domain)
        if log:
            log("stage2", "crt.sh: %d اسم" % len(ct))
        names |= ct

    found_guess = set()
    for label in COMMON:
        if scope.expired() or scope.stopped():
            break
        candidate = "%s.%s" % (label, domain)
        if _resolves(candidate):
            found_guess.add(candidate)
    names |= found_guess
    if log:
        log("stage2", "أسماء شائعة بتحل: %d" % len(found_guess))

    names.discard(domain)
    names.discard("www." + domain)
    ordered = sorted(names)[:MAX_NAMES]

    alive: List[dict] = []
    for name in ordered:
        if scope.expired() or scope.stopped() or scope.remaining_requests() <= 6:
            break
        if not scope.may_scan(name):
            continue  # the guard refused it: not ours, or it resolves internally
        try:
            r = client.get("https://%s/" % name, follow_redirects=1, read_body=False)
        except (BudgetExhausted, OutOfScope):
            continue
        except Exception:
            continue
        if r.status and r.status < 500:
            alive.append({"host": name, "status": r.status,
                          "server": r.header("server")[:40],
                          "title": ""})

    if alive:
        listing = " · ".join("%s (%s)" % (a["host"], a["status"]) for a in alive[:8])
        findings.append(Finding(
            check="subdomains", severity="low",
            title_ar="نطاقات فرعية شغالة — %d" % len(alive),
            what_ar="لقيت %d نطاق فرعي بيرد: %s" % (len(alive), listing),
            why_ar="كل نطاق فرعي هو باب تاني لنفس المشروع، وغالبًا بيبقى أقل تحصينًا "
                   "من الموقع الأساسي: بيئة تجريب أو لوحة إدارة أو نسخة قديمة.",
            fix_ar="راجع كل نطاق: شيل اللي مش مستخدم، وحط عليه نفس الحماية والتحويل لـ HTTPS.",
            evidence="crt.sh + DNS · " + ", ".join(a["host"] for a in alive[:10]),
            url="https://" + alive[0]["host"],
            confidence="confirmed",
            extra={"hosts": ",".join(a["host"] for a in alive[:10])}))

        # a subdomain that answers with a login/admin surface is worth a louder line
        for a in alive:
            if any(w in a["host"] for w in ("admin", "staging", "stage", "dev", "test",
                                            "backup", "db", "sql", "git", "jenkins")):
                findings.append(Finding(
                    check="subdomains", severity="medium",
                    title_ar="نطاق فرعي حساس شغال — %s" % a["host"],
                    what_ar="%s بيرد بحالة %s." % (a["host"], a["status"]),
                    why_ar="الأسماء دي بتكشف بيئات إدارة أو تجريب، ودي اللي بتتنسى من "
                           "التحديثات والمراقبة.",
                    fix_ar="اقفله لو مش محتاجه، أو حطه وراء VPN/مصادقة وحدّثه.",
                    evidence="GET https://%s/ -> %s · server: %s" % (
                        a["host"], a["status"], a["server"] or "?"),
                    url="https://" + a["host"]))
                break

    return findings
