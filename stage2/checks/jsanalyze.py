"""JavaScript analysis: what the site's own scripts give away.

Reads the JS files the crawl found (same host only) and pulls out two things:
  * secrets that were shipped to the browser by mistake - cloud keys, tokens,
    private keys, connection strings;
  * the endpoints and paths the front-end talks to, which are the map of the
    API surface and the input for the injection phase.

A key found in a JS file is only reported as high when the pattern is a real
credential shape. The value is stored whole in the owner's own report - he needs
to see it to rotate it - and masked only when the report is rendered for a
public share link (stage2/secrets.py).
"""

from __future__ import annotations

import re
from typing import Dict, List

from ..model import Finding, Scope
from ..webclient import BudgetExhausted, Client, OutOfScope

MAX_FILES = 10
MAX_BYTES = 400_000

SECRETS = [
    ("Google API key", "high", re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
     "المفتاح ده بيستخدم خدمات جوجل المدفوعة على حسابك. لو مش مقيد بالدومين، أي حد ياخده يشتغل عليه."),
    ("AWS access key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "مفتاح وصول لحساب AWS. لو معاه السري، الحساب كله في إيد اللي لاقاه."),
    ("Stripe secret key", "critical", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"),
     "مفتاح Stripe السري بيسمح بخصم واسترجاع أموال. مكانه السيرفر مش المتصفح."),
    ("GitHub token", "critical", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"),
     "توكن GitHub بيسمح بالوصول للريبو: قراءة الكود وربما الكتابة عليه."),
    ("Slack token", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
     "توكن Slack بيسمح بقراءة رسائل الفريق أو الكتابة في القنوات."),
    ("Private key", "critical", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
     "مفتاح خاص مكتوب في ملف بيوصلك للمتصفح. أي حد عنده الملف عنده المفتاح."),
    ("JWT", "medium", re.compile(r"\beyJ[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{6,}"),
     "توكن جلسة مكتوب في الكود. لو لسه صالح، اللي يقراه يدخل بجلسة صاحبه."),
    ("Firebase config", "info", re.compile(r'"?(?:apiKey|authDomain|databaseURL)"?\s*:\s*"[^"]{8,}"'),
     "إعداد Firebase في المتصفح ده طبيعي في تطبيقات Firebase، بس لازم قواعد الأمان "
     "تكون مضبوطة والمفتاح مقيد بالدومين."),
]

_ABS_URL = re.compile(r"https?://[a-zA-Z0-9\.\-]+\.[a-zA-Z]{2,}[^\s\"'`<>\\)]{0,60}")
_PATH = re.compile(r"[\"'`](/[a-zA-Z0-9_\-./]{2,60}(?:\?[^\s\"'`<>\\)]{0,60})?)[\"'`]")
_SOURCEMAP = re.compile(r"sourceMappingURL=([^\s*]+)")


def _mask(value: str) -> str:
    """His own report shows the real value; the share link masks it on the way out."""
    return value


def run(scope: Scope, client: Client, js_urls: List[str], log=None) -> List[Finding]:
    findings: List[Finding] = []
    if not js_urls:
        if log:
            log("stage2", "مفيش ملفات جافاسكريبت في الصفحات اللي اتزحفت.")
        return findings

    seen_paths: Dict[str, str] = {}
    seen_hosts: Dict[str, str] = {}
    maps: List[str] = []

    for url in js_urls[:MAX_FILES]:
        if scope.expired() or scope.stopped() or scope.remaining_requests() <= 5:
            break
        try:
            r = client.get(url, follow_redirects=1)
        except (BudgetExhausted, OutOfScope):
            break
        except Exception:
            continue
        if r.status != 200:
            continue
        text = r.text[:MAX_BYTES]
        name = url.rsplit("/", 1)[-1][:40]

        for label, sev, pattern, why in SECRETS:
            m = pattern.search(text)
            if not m:
                continue
            value = m.group(0)
            findings.append(Finding(
                check="js", severity=sev,
                title_ar="مفتاح مكشوف في جافاسكريبت — %s" % label,
                what_ar="ملف %s فيه %s: %s" % (name, label, _mask(value)),
                why_ar=why,
                fix_ar="شيل المفتاح من كود الواجهة ونقل الاستخدام للسيرفر، واعمل تدوير "
                       "للمفتاح الحالي لأنه بقى مكشوف.",
                evidence="%s · %s: %s" % (url, label, _mask(value)),
                url=url, confidence="confirmed",
                extra={"secret": label}))

        for m in _SOURCEMAP.finditer(text):
            maps.append(m.group(1)[:80])

        for m in _ABS_URL.finditer(text):
            u = m.group(0).rstrip(".,;")
            host = u.split("/")[2].lower() if "//" in u else ""
            if host and host != scope.host and not host.endswith("." + scope.host):
                seen_hosts.setdefault(host, u[:120])
        for m in _PATH.finditer(text):
            p = m.group(1)
            if p.startswith("//") or p.startswith("/static/") or p.endswith(".js"):
                continue
            seen_paths.setdefault(p.split("?")[0][:60], p[:120])

    if seen_paths:
        sample = list(seen_paths.items())[:10]
        findings.append(Finding(
            check="js", severity="info",
            title_ar="مسارات داخلية ظاهرة في جافاسكريبت — %d" % len(seen_paths),
            what_ar="الملفات بتكشف %d مسار: %s" % (
                len(seen_paths), " · ".join(p for p, _ in sample[:8])),
            why_ar="ده خريطة الـ API اللي الواجهة بتكلمها. مش ثغرة، بس بيوفر على أي حد "
                   "يعرف يجرّب فين، وبيوري مسارات مش موثقة.",
            fix_ar="متخليش المسارات الإدارية في كود الواجهة، وأضف مصادقة على كل مسار "
                   "من السيرفر مش من الواجهة.",
            evidence=", ".join(v for _, v in sample[:10]),
            url=scope.base_url, confidence="confirmed",
            extra={"paths": ",".join(p for p, _ in sample[:10])}))

    if seen_hosts:
        findings.append(Finding(
            check="js", severity="info",
            title_ar="خدمات خارجية بتكلمها الواجهة — %d" % len(seen_hosts),
            what_ar="النطاقات: %s" % " · ".join(list(seen_hosts)[:8]),
            why_ar="كل نطاق خارجي هو طرف تالت في مسار البيانات، ولازم يبقى معروف ومحدد "
                   "في سياسة الأمان.",
            fix_ar="راجع القايمة واقصرها على اللي مستخدم فعلًا.",
            evidence=", ".join(list(seen_hosts.values())[:8]),
            url=scope.base_url, confidence="confirmed"))

    if maps:
        findings.append(Finding(
            check="js", severity="low",
            title_ar="سورس ماب مكشوف",
            what_ar="ملف جافاسكريبت بيشاور على source map: %s" % maps[0],
            why_ar="السورس ماب بيرجع كود المشروع الأصلي بأسماء الملفات والتعليقات، "
                   "وده بيسهّل مراجعة الكود من بره.",
            fix_ar="شيل ملفات .map من الإنتاج.",
            evidence=maps[0], url=scope.base_url))

    if log:
        log("stage2", "تحليل JS: %d ملف · %d مسار · %d نطاق خارجي" % (
            min(len(js_urls), MAX_FILES), len(seen_paths), len(seen_hosts)))
    return findings
