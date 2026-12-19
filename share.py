"""The public, read-only report page behind a share link.

This is the only renderer that is allowed to see a shared scan, and it is given
an already-masked snapshot: the caller (server.py) runs stage2.secrets.mask_snapshot
first and passes the result here. Nothing in this file reaches back into the
database, so there is no path from the shared page to an unmasked value.

The page carries no link into the app (those routes need the key), no script,
and no reference to the app's static files.
"""

from __future__ import annotations

import html
import time
from typing import Dict, List

SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة",
          "low": "منخفضة", "info": "معلومة", "good": "سليم"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "good": 5}


def _e(text) -> str:
    return html.escape(str(text if text is not None else ""), quote=True)


def _when(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(ts)))
    except Exception:
        return "—"


CSS = """
*{box-sizing:border-box}
body{margin:0;background:#070a09;color:#c8d6cf;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;
  direction:rtl;line-height:1.7}
.wrap{max-width:820px;margin:0 auto;padding:28px 18px 60px}
.banner{border:1px solid rgba(59,226,122,.35);background:rgba(59,226,122,.06);border-radius:10px;
  padding:10px 13px;font-size:12.5px;color:#9fe7b8;margin-bottom:18px}
h1{font-size:20px;margin:0 0 4px}
.sub{font-size:12px;color:#7d8f86;margin-bottom:18px}
.head{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
.score{font-size:34px;font-weight:700;color:#3be27a}
.score small{font-size:12px;color:#7d8f86;font-weight:400}
.counts{display:flex;gap:8px;flex-wrap:wrap;font-size:11.5px}
.counts span{border:1px solid #1e2a25;border-radius:6px;padding:3px 8px;color:#9db0a7}
.summary{background:#0d1311;border:1px solid #1e2a25;border-radius:10px;padding:12px 14px;
  font-size:13.5px;margin:14px 0 22px;white-space:pre-wrap}
.f{border:1px solid #1e2a25;border-right:3px solid #2a3a33;border-radius:10px;padding:12px 14px;margin-bottom:12px}
.f.critical{border-right-color:#ff4d4d}.f.high{border-right-color:#ff8a3d}
.f.medium{border-right-color:#ffd23d}.f.low{border-right-color:#3ba7e2}
.f h3{margin:0 0 6px;font-size:14px}
.tag{font-size:10.5px;border-radius:5px;padding:1px 6px;margin-left:6px;background:#16211d;color:#9db0a7}
.kv{font-size:12.5px;margin:5px 0}
.kv b{color:#8fa89c;font-weight:600}
pre{background:#040706;border:1px solid #16211d;border-radius:8px;padding:10px;font-size:11px;
  direction:ltr;text-align:left;overflow:auto;max-height:260px;color:#b9c7c0;white-space:pre-wrap;
  word-break:break-word;font-family:ui-monospace,Menlo,monospace}
.ev{font-size:11px;color:#7d8f86;direction:ltr;text-align:left;word-break:break-all}
.foot{margin-top:26px;font-size:11px;color:#5f6f68;border-top:1px solid #16211d;padding-top:12px}
"""


def render(snap: Dict, token: str) -> str:
    findings: List[Dict] = snap.get("findings") or []
    findings = sorted(findings, key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
    counts = snap.get("counts") or {}
    score = snap.get("score")
    meta = snap.get("meta") or {}
    rec = meta.get("target_record") or {}

    parts = [
        "<!doctype html><html dir=\"rtl\" lang=\"ar\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<meta name=\"robots\" content=\"noindex,nofollow\">",
        "<title>تقرير فينرير — %s</title>" % _e(snap.get("target")),
        "<style>%s</style></head><body><div class=\"wrap\">" % CSS,
        "<div class=\"banner\">نسخة مشتركة للقراءة فقط. القيم الحساسة مخفية هنا، "
        "والمفتاح بتاع فينرير مش موجود في اللينك ده.</div>",
        "<h1>تقرير فينرير — %s</h1>" % _e(snap.get("target")),
        "<div class=\"sub\">%s · لينك مشترك</div>" % _e(_when(snap.get("started_at"))),
    ]
    if rec.get("added_at"):
        parts.append("<div class=\"sub\">الهدف في القايمة من %s · %s</div>" % (
            _e(_when(rec["added_at"])),
            "من شاشة فينرير" if (rec.get("added_by") or "app") == "app" else _e(rec.get("added_by"))))
    parts.append("<div class=\"head\"><div class=\"score\">%s<small>/100</small></div><div class=\"counts\">" % _e(score))
    for sev in ("critical", "high", "medium", "low", "info", "good"):
        n = counts.get(sev, 0)
        if n:
            parts.append("<span>%s: %s</span>" % (_e(SEV_AR.get(sev, sev)), _e(n)))
    parts.append("</div></div>")
    if snap.get("summary"):
        parts.append("<div class=\"summary\">%s</div>" % _e(snap.get("summary")))

    for f in findings:
        if f.get("severity") == "good":
            continue
        parts.append("<div class=\"f %s\"><h3>%s<span class=\"tag\">%s</span></h3>" % (
            _e(f.get("severity")), _e(f.get("title")), _e(SEV_AR.get(f.get("severity"), ""))))
        for label, field in (("إيه ده", "what"), ("ليه مهم", "why"), ("إزاي تصلّح", "fix")):
            if f.get(field):
                parts.append("<div class=\"kv\"><b>%s:</b> %s</div>" % (label, _e(f.get(field))))
        if f.get("snippet"):
            parts.append("<pre>%s</pre>" % _e(f.get("snippet")))
        if f.get("evidence"):
            parts.append("<div class=\"ev\">%s</div>" % _e(f.get("evidence")))
        parts.append("</div>")

    parts.append("<div class=\"foot\">تقرير من فينرير. الفحص بيشوف الظاهر من بره بس، "
                 "ومش بديل عن مراجعة كود. الرابط ده مقفول بمفتاحه الخاص وممكن يتلغي في أي وقت."
                 "</div></div></body></html>")
    return "".join(parts)


def render_gone(reason: str) -> str:
    return ("<!doctype html><html dir=\"rtl\" lang=\"ar\"><head><meta charset=\"utf-8\">"
            "<meta name=\"robots\" content=\"noindex\"><title>الرابط مش متاح</title>"
            "<style>%s</style></head><body><div class=\"wrap\"><h1>الرابط مش متاح</h1>"
            "<div class=\"kv\">%s</div></div></body></html>") % (CSS, _e(reason))
