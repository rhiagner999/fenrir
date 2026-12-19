"""Known-CVE matching, driven by nuclei's own CVE templates.

Why nuclei rather than a version table: every CVE template carries its own
matcher, so a hit is evidence from the target itself, not a guess from a version
string. We never invent a CVE id or a severity; both come from the template
metadata that produced the hit.

Only cve-tagged templates run here, with the intrusive families excluded
(dos, fuzz, intrusive, brute-force, headless). fahis.py's own nuclei pass keeps
running the misconfiguration/exposure templates, unchanged.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from typing import List, Optional

from ..model import Finding, Scope

EXCLUDE_TAGS = "dos,fuzz,intrusive,brute-force,headless,default-login,file-upload"


def _sev(raw: str) -> str:
    s = (raw or "").lower()
    return s if s in ("critical", "high", "medium", "low", "info") else "medium"


def run(scope: Scope, host: str, nuclei_bin: str, templates: str,
        timeout: int = 75, log=None, services=None) -> List[Finding]:
    # He asked for known-CVE checks against the versions the scan actually
    # finds. With no detected product there is nothing to match, and running
    # every cve template anyway is minutes of load on the target for nothing.
    if services is not None and not services:
        if log:
            log("stage2", "مفيش إصدارات خدمات اتكشفت — مطابقة الثغرات المعروفة اتخطت.")
        return []
    if not nuclei_bin or not os.path.exists(nuclei_bin):
        if log:
            log("stage2", "nuclei مش متثبت — فحص الثغرات المعروفة بالإصدار اتخطى.")
        return []
    if not templates or not os.path.isdir(os.path.join(templates, "http", "cves")):
        if log:
            log("stage2", "مجلد تمبليتس الـ CVE مش موجود (%s/http/cves) — اتخطى." % templates)
        return []

    cmd = [
        nuclei_bin,
        "-u", "https://" + host,
        "-t", os.path.join(templates, "http", "cves"),
        "-jsonl", "-silent", "-nc",
        "-severity", "critical,high,medium",
        "-etags", EXCLUDE_TAGS,
        "-rl", "30", "-c", "5",
        "-timeout", "8", "-retries", "1",
        "-H", "User-Agent: Fenrir/1.1 (owner-authorized scan)",
    ]
    if log:
        log("stage2", "$ nuclei -tags cve · %s" % host)
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        if log:
            log("stage2", "nuclei (cve) خلص بالوقت بعد %ds" % timeout)
        out = (exc.stdout or "")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return _parse(out, scope, log)
    except Exception as exc:
        if log:
            log("stage2", "nuclei (cve) فشل: %s" % exc)
        return []

    if log:
        log("stage2", "nuclei (cve) خلص في %.1fs" % (time.time() - started))
    return _parse(proc.stdout or "", scope, log)


def _parse(stdout: str, scope: Scope, log=None) -> List[Finding]:
    out: List[Finding] = []
    seen = set()
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        tid = obj.get("template-id") or ""
        if not tid or tid in seen:
            continue
        info = obj.get("info") or {}
        sev = _sev(info.get("severity"))
        if sev == "info":
            continue
        seen.add(tid)
        name = info.get("name") or tid
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        cves = [c for c in cves if c]
        cvss = cls.get("cvss-score")
        matched = obj.get("matched-at") or obj.get("host") or ""
        matcher = obj.get("matcher-name") or ""
        desc = (info.get("description") or "").strip()
        desc_ar = _short_ar(desc)

        what = "التمبليت %s اتحقق على الهدف." % tid
        if cves:
            what = "التمبليت %s (%s) اتحقق على الهدف." % (tid, ", ".join(cves[:3]))
        if desc_ar:
            what += " " + desc_ar

        ev = "matched-at: %s" % matched
        if matcher:
            ev += " · matcher: %s" % matcher
        if cves:
            ev += " · " + ", ".join(cves[:3])
        if cvss:
            ev += " · CVSS %s" % cvss

        out.append(Finding(
            check="cve",
            severity=sev,
            title_ar="ثغرة معروفة — %s" % (cves[0] if cves else name),
            what_ar=what,
            why_ar="التمبليت ده بيختبر الثغرة على الهدف نفسه وبيرجّع نتيجة إيجابية، "
                   "يعني الحالة اللي بيوصفها موجودة عندك مش مجرد إصدار قديم.",
            fix_ar="اقرا تفاصيل التمبليت %s (%s) وطبّق التحديث أو التخفيف اللي بيوصي بيه المصدر." % (
                tid, name),
            evidence=ev,
            url=matched or ("https://" + scope.host),
            confidence="confirmed",
            extra={"template": tid, "cves": ",".join(cves[:3])}))
        if log:
            log("stage2", "  CVE match: %s · %s" % (tid, matched))
    return out


def _short_ar(desc: str) -> str:
    """nuclei descriptions are English; keep a short quote, never a translation claim."""
    if not desc:
        return ""
    one = " ".join(desc.split())
    return ("(وصف التمبليت: %s)" % one[:200]) if one else ""
