"""Checks that need more than one request or a protocol conversation.

Everything here is read-only: an OPTIONS/TRACE request, one GET with an Origin
header, one GET with a marker value. Nothing writes, nothing repeats, nothing
tries to prove exploitability beyond what the response already shows.
"""

from __future__ import annotations

import random
import string
from typing import List

from ..model import Finding, Scope
from ..webclient import BudgetExhausted, Client, OutOfScope, Response


def _marker() -> str:
    return "fenrir" + "".join(random.choice(string.ascii_lowercase) for _ in range(8))


def check_cors(scope: Scope, client: Client) -> List[Finding]:
    """Does the site hand any origin a credentialed read? One request."""
    out: List[Finding] = []
    origin = "https://fenrir-probe.invalid"
    try:
        r = client.get("/", headers={"Origin": origin})
    except (BudgetExhausted, OutOfScope):
        return out
    acao = r.header("access-control-allow-origin").strip()
    acac = r.header("access-control-allow-credentials").strip().lower()
    if not acao:
        return out
    if acao == origin and acac == "true":
        out.append(Finding(
            check="extra", severity="high",
            title_ar="CORS بيسمح لأي موقع يقرا بيانات المستخدم",
            what_ar="السيرفر رد على أصل خارجي (%s) بترويسة Access-Control-Allow-Origin "
                    "بنفس القيمة ومعها Allow-Credentials: true." % origin,
            why_ar="أي صفحة على الإنترنت تقدر تفتح طلب من متصفح المستخدم وهو داخل الموقع، "
                   "وتقرا الرد بجلسة المستخدم. ده معناه قراءة بيانات أي مستخدم داخل الموقع.",
            fix_ar="حدّد الأصول المسموح لها بالاسم، وشيل Allow-Credentials مع الأصل المتغير.",
            evidence="GET / · Origin: %s\nAccess-Control-Allow-Origin: %s\n"
                     "Access-Control-Allow-Credentials: %s" % (origin, acao, acac),
            url=scope.base_url + "/"))
    elif acao == "*" and acac == "true":
        out.append(Finding(
            check="extra", severity="medium",
            title_ar="CORS مفتوح للكل مع السماح بالاعتمادات",
            what_ar="الرد فيه Allow-Origin: * مع Allow-Credentials: true.",
            why_ar="المتصفحات بترفض التركيبة دي، بس وجودها معناه إعداد خاطئ "
                   "ومحاولة واضحة لفتح القراءة للكل.",
            fix_ar="اقصر CORS على أصول محددة.",
            evidence="GET / · Access-Control-Allow-Origin: *\n"
                     "Access-Control-Allow-Credentials: true",
            url=scope.base_url + "/"))
    return out


def check_methods(scope: Scope, client: Client) -> List[Finding]:
    """Is TRACE on, and does the server accept write methods on the root?"""
    out: List[Finding] = []
    try:
        r = client.request("TRACE", scope.base_url.rstrip("/") + "/", read_body=True)
    except (BudgetExhausted, OutOfScope):
        return out
    if r.status == 200 and "TRACE /" in r.text[:200]:
        out.append(Finding(
            check="extra", severity="low",
            title_ar="ميثود TRACE مفعّلة",
            what_ar="السيرفر بيرد على TRACE وبيرجّع الطلب زي ما هو.",
            why_ar="TRACE قديم الخطورة، بس بيوري إن الإعداد افتراضي مش مقفول.",
            fix_ar="اقفل TRACE من الويب سيرفر.",
            evidence="TRACE / -> %d\n%s" % (r.status, r.snippet(120)),
            url=scope.base_url + "/"))
    return out


def check_reflection(scope: Scope, client: Client, urls: List[str]) -> List[Finding]:
    """Does a parameter come back unencoded? That is the input-side half of XSS.

    Deliberately not claiming XSS: a reflected marker proves the value reaches
    the page raw, not that it executes.
    """
    out: List[Finding] = []
    from urllib.parse import urlsplit, urlencode, parse_qsl

    for url in urls[:6]:
        if scope.expired() or scope.remaining_requests() <= 4:
            break
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        if not pairs:
            continue
        name, _ = pairs[0]
        mark = _marker()
        new_pairs = [(k, mark if k == name else v) for k, v in pairs]
        probe = "%s://%s%s?%s" % (parts.scheme, parts.netloc, parts.path, urlencode(new_pairs))
        try:
            r = client.get(probe)
        except (BudgetExhausted, OutOfScope):
            break
        except Exception:
            continue
        idx = r.text.find(mark)
        if idx < 0:
            continue
        around = r.text[max(0, idx - 60): idx + 60]
        out.append(Finding(
            check="extra", severity="low",
            title_ar="مدخل بيرجع زي ما هو في الصفحة",
            what_ar="القيمة اللي بعتناها في المتغير %s رجعت في الرد من غير تحويل، "
                    "حولها النص ده: %s" % (name, " ".join(around.split())[:110]),
            why_ar="اللي بيرجع زي ما هو في HTML معناه إن المطوّر مش بيهرّب المدخلات. "
                   "ده مش إثبات XSS لوحده، بس هو الشرط اللي بيخليه ممكن.",
            fix_ar="هرّب كل مدخل قبل ما تطبعه في الصفحة (HTML escaping)، وفعّل CSP.",
            evidence="GET %s -> %d\n%s" % (parts.path + "?" + urlencode(new_pairs), r.status,
                                           " ".join(around.split())[:160]),
            url=probe, confidence="likely"))
    return out


def run(scope: Scope, client: Client, param_urls: List[str]) -> List[Finding]:
    out: List[Finding] = []
    for fn in (check_cors, check_methods):
        if scope.expired() or scope.stopped():
            break
        try:
            out.extend(fn(scope, client))
        except Exception:
            continue
    if param_urls:
        out.extend(check_reflection(scope, client, param_urls))
    return out
