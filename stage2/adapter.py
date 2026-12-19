"""The only file that knows about engine.py.

engine.Scan calls adapter.run_deep(self, root) once, after its own phases. Every
new check runs behind the same guard the rest of the app uses: the authorize
callable the server put on the scan (GUARD.authorize), asked again for each host.

Mapping to the report: a stage-2 Finding becomes the same dict shape the app
already renders (key, severity, title, what, why, fix, tool, evidence), with a
key prefix that engine.area_of understands, so the score keeps its meaning and
the Markdown report needs no change at all.
"""

from __future__ import annotations

import os
import re
import shutil
from typing import Callable, Dict, List, Optional

from .model import Finding, Scope
from .runner import DeepScan
from .webclient import Client

DEEP_PHASES = [
    ("session", "الدخول والجلسة", 3),
    ("crawl", "صفحات الموقع والجلسة", 5),
    ("subdomains", "النطاقات الفرعية", 4),
    ("js", "تحليل جافاسكريبت", 4),
    ("deepweb", "ملفات ومسارات موسّعة", 8),
    ("services", "الخدمات والإصدارات", 6),
    ("cve", "ثغرات معروفة بالإصدار", 6),
    ("inject", "فحص الحقن", 4),
    ("proof", "إثبات الثغرة", 2),
]

PREFIX = {
    "session": "session",
    "subdomains": "sub",
    "js": "js",
    "exposure": "expose",
    "extra": "webx",
    "services": "svc",
    "cve": "cve",
    "injection": "inject",
}

TOOL_LABEL = {
    "exposure": "checks",
    "extra": "checks",
    "services": "nmap",
    "cve": "nuclei",
    "injection": "sqlmap",
}


def _slug(text: str) -> str:
    t = re.sub(r"[^\w\u0600-\u06FF]+", "-", text or "").strip("-")
    return (t[:40] or "x").lower()


def _find_tool(name: str, env_var: str, candidates: List[str]) -> str:
    p = os.environ.get(env_var)
    if p and os.path.exists(p):
        return p
    p = shutil.which(name)
    if p:
        return p
    for c in candidates:
        c = os.path.expanduser(c)
        if os.path.exists(c):
            return c
    return ""


def _to_dict(f: Finding, index: int) -> dict:
    prefix = PREFIX.get(f.check, "deep")
    key = "%s.%s" % (prefix, _slug(f.title_ar))
    if f.check == "services":
        key = "svc.%s" % _slug(f.extra.get("port") or f.title_ar)
    if f.check == "cve" and f.extra.get("template"):
        key = "cve.%s" % _slug(f.extra["template"])
    if f.check == "injection" and f.extra.get("parameter"):
        key = "inject.%s" % _slug(f.extra["parameter"])
    evidence = f.evidence or ""
    if f.verified:
        evidence = "✅ مُتحقَّق · " + evidence
    return {
        "key": key,
        "severity": f.severity,
        "title": f.title_ar,
        "what": f.what_ar,
        "why": f.why_ar,
        "fix": f.fix_ar,
        "tool": TOOL_LABEL.get(f.check, "checks"),
        "evidence": evidence[:400],
    }


def skip_all(scan) -> None:
    """Tell the UI the deep phases will not run (unreachable target, etc.)."""
    for key, _label, _w in DEEP_PHASES:
        scan.emit("phase", phase=key, state="skip")


def run_deep(scan, root: str, authorize: Optional[Callable] = None) -> None:
    """Called by engine.Scan after its own phases."""
    host = scan.meta.get("host") or scan.target
    auth = authorize or getattr(scan, "authorize", None)

    if scan.profile == "quick":
        for key, _label, _w in DEEP_PHASES:
            scan.emit("phase", phase=key, state="skip")
        scan.log("stage2", "الملف السريع: الفحص العميق اتخطى (شغّل «فحص كامل»).")
        return
    if auth is None:
        for key, _label, _w in DEEP_PHASES:
            scan.emit("phase", phase=key, state="skip")
        scan.log("stage2", "مفيش دالة تصريح على الفحص — الفحص العميق اتخطى.")
        return

    def _authorize(h: str) -> bool:
        try:
            return bool(auth(h))
        except Exception:
            return False

    if not _authorize(host):
        for key, _label, _w in DEEP_PHASES:
            scan.emit("phase", phase=key, state="skip")
        scan.log("stage2", "الحاجز رفض الهدف %s — مفيش فحص عميق." % host)
        return

    base_url = scan.meta.get("url") or ("https://" + host)
    scope = Scope(
        host=host,
        base_url=base_url,
        authorize=_authorize,
        max_requests=int(os.environ.get("FENRIR_DEEP_REQUESTS") or os.environ.get("MIRSAD_DEEP_REQUESTS") or "320"),
        deadline_s=float(os.environ.get("FENRIR_DEEP_SECONDS") or os.environ.get("MIRSAD_DEEP_SECONDS") or "210"),
        should_stop=lambda: bool(getattr(scan, "_stopped", False)),
        user_agent="Fenrir/1.1 (owner-authorized scan)",
    )

    def on_request(line: str) -> None:
        scan.log("http", line)

    client = Client(scope, on_request=on_request)
    deep = DeepScan(scope, client, log=lambda tool, text: scan.log(tool, text))

    nmap_bin = _find_tool("nmap", "NMAP_BIN",
                          ["~/fenrir-tools/nmap", "~/mirsad-tools/nmap", "/usr/bin/nmap", "/usr/local/bin/nmap"])
    datadir = os.environ.get("NMAP_DATADIR") or "/usr/share/nmap"
    nuclei_bin = _find_tool("nuclei", "NUCLEI_BIN", ["~/fenrir-tools/nuclei", "~/mirsad-tools/nuclei"])
    templates = os.environ.get("NUCLEI_TEMPLATES") or os.path.expanduser("~/mirsad-tools/tpl")
    sqlmap_bin = _find_tool("sqlmap", "SQLMAP_BIN",
                            ["~/fenrir-tools/sqlmap/sqlmap.py", "~/mirsad-tools/sqlmap/sqlmap.py", "/usr/bin/sqlmap",
                             "/usr/local/bin/sqlmap"])

    known_ports = list(scan.meta.get("open_ports") or [])
    scan.meta["deep"] = {"tools": {}, "requests": 0}

    def phase(key: str, label: str):
        scan._phase_start(key, label)

    def done(key: str, count: int):
        scan._phase_done(key, count)

    # ---------------------------------------------------------- session
    spec = getattr(scan, "_auth_spec", None)
    phase("session", "الدخول والجلسة")
    if spec is None or (getattr(spec, "mode", "none") in ("", "none")):
        scan.emit("phase", phase="session", state="skip")
    else:
        res = deep.session(spec) or {}
        scan.meta["auth"] = {"mode": res.get("mode"), "ok": bool(res.get("ok")),
                             "note": res.get("note") or ""}
        scan.log("stage2", "الجلسة: %s" % (res.get("note") or ""))
        done("session", 1 if res.get("ok") else 0)

    # ---------------------------------------------------------- crawl
    phase("crawl", "صفحات الموقع والجلسة")
    found = deep.crawl(spec)
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    done("crawl", len(deep.pages))
    scan.meta["crawl"] = {"pages": len(deep.pages), "js": len(deep.js_files),
                          "params": len(deep.param_urls)}

    # ---------------------------------------------------------- subdomains
    phase("subdomains", "النطاقات الفرعية")
    found = deep.subdomains(scan.meta.get("matched_target") or host)
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    done("subdomains", len(found))

    # ---------------------------------------------------------- javascript
    phase("js", "تحليل جافاسكريبت")
    found = deep.javascript()
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    done("js", len(found))

    # ---------------------------------------------------------- deep web
    phase("deepweb", "ملفات ومسارات موسّعة")
    found = deep.web()
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    done("deepweb", len(found))

    # ---------------------------------------------------------- services
    phase("services", "الخدمات والإصدارات")
    found = deep.services_phase(known_ports, nmap_bin, datadir)
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    scan.meta["deep"]["tools"]["nmap_sv"] = bool(nmap_bin)
    done("services", len(found))

    # ---------------------------------------------------------- cve
    phase("cve", "ثغرات معروفة بالإصدار")
    found = deep.cve_phase(nuclei_bin, templates)
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    scan.meta["deep"]["tools"]["nuclei_cve"] = bool(nuclei_bin)
    done("cve", len(found))

    # ---------------------------------------------------------- injection
    phase("inject", "فحص الحقن")
    found = deep.inject_phase(sqlmap_bin)
    for f in found:
        scan.add_finding(_to_dict(f, 0))
    scan.meta["deep"]["tools"]["sqlmap"] = bool(sqlmap_bin)
    done("inject", len(found))

    # ---------------------------------------------------------- proof
    phase("proof", "إثبات الثغرة")
    verified = deep.proof_phase()
    done("proof", verified)

    scan.meta["deep"]["requests"] = scope.requests_made
    scan.meta["deep"]["blocked"] = scope.requests_blocked
    scan.meta["deep"]["services"] = [
        {"port": s.port, "product": s.product, "version": s.version}
        for s in deep.services
    ]
    scan.log("stage2", "الفحص العميق خلص: %d طلب · %d نتيجة · %d متحقَّق منها" % (
        scope.requests_made, len(deep.findings), verified))
