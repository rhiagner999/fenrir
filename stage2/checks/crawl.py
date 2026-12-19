"""Bounded crawl: the pages the rest of the scan should look at.

Without a session it maps the public site (links, forms, JS files) so the
injection phase has real parameters to test. With a session it also reaches the
pages behind the login, and proves which of those pages really are protected by
fetching a few of them once without the cookies.

Read-only: GET only, same host only, capped page count, and it stops on the
scan's deadline like every other check.
"""

from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..model import Finding, Scope
from ..webclient import BudgetExhausted, Client, OutOfScope

_LINK = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.I)
_SCRIPT = re.compile(r"""src\s*=\s*["']([^"']+\.m?js[^"']*)["']""", re.I)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _same_host(url: str, host: str) -> bool:
    h = urlsplit(url).hostname or ""
    return h.lower() == host


LOGIN_HINT = ("login", "signin", "sign-in", "sign_in", "auth", "sso", "session/new")


def run(scope: Scope, client: Client, max_pages: int = 15, log=None,
        seeds=None) -> Dict[str, object]:
    pages: List[dict] = []
    js: List[str] = []
    params: List[str] = []
    seen = set()
    queue = [scope.base_url.rstrip("/") + "/"]
    for extra in (seeds or []):
        if extra and extra.startswith(scope.base_url) and extra not in queue:
            queue.insert(0, extra)
    anonymous = client.clone_without_cookies()
    protected: List[str] = []

    while queue and len(pages) < max_pages:
        if scope.expired() or scope.stopped() or scope.remaining_requests() <= 8:
            break
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            r = client.get(url, follow_redirects=2)
        except BudgetExhausted:
            break
        except OutOfScope:
            continue
        except Exception:
            continue
        if r.status != 200:
            continue
        title = ""
        m = _TITLE.search(r.text[:4000])
        if m:
            title = " ".join(m.group(1).split())[:80]
        pages.append({"url": r.url or url, "status": r.status, "title": title})

        for href in _LINK.finditer(r.text[:200000]):
            link = urljoin(r.url or url, href.group(1).strip())
            if not _same_host(link, scope.host):
                continue
            if link.endswith((".js", ".mjs")):
                if link not in js:
                    js.append(link)
                continue
            if "?" in link and parse_qsl(urlsplit(link).query, keep_blank_values=True):
                if link not in params:
                    params.append(link)
            if link not in seen and len(seen) + len(queue) < max_pages * 4:
                queue.append(link)
        for s in _SCRIPT.finditer(r.text[:200000]):
            link = urljoin(r.url or url, s.group(1).strip())
            if _same_host(link, scope.host) and link not in js:
                js.append(link)

    # Which of the pages we just read actually need the session?
    if client.cookies and len(pages) > 1:
        for page in pages[1:6]:
            if scope.remaining_requests() <= 4:
                break
            try:
                r2 = anonymous.get(page["url"], follow_redirects=0)
            except (BudgetExhausted, OutOfScope):
                break
            except Exception:
                continue
            if any(h in page["url"].lower() for h in LOGIN_HINT):
                continue
            if r2.status in (301, 302, 303, 307, 308) or r2.status in (401, 403):
                protected.append(page["url"])
            elif r2.status == 200:
                body = r2.text[:20000].lower()
                if 'type="password"' in body:
                    protected.append(page["url"])

    if log:
        log("stage2", "زحف: %d صفحة · %d ملف جافاسكريبت · %d رابط بمتغيرات%s" % (
            len(pages), len(js), len(params),
            (" · %d صفحة محمية" % len(protected)) if protected else ""))
    return {"pages": pages, "js": js, "params": params, "protected": protected}


def findings(scope: Scope, crawl: Dict[str, object], auth_result: dict) -> List[Finding]:
    out: List[Finding] = []
    pages = crawl.get("pages") or []
    protected = crawl.get("protected") or []
    if auth_result.get("mode") not in ("", "none", None):
        if not auth_result.get("ok"):
            out.append(Finding(
                check="session", severity="info",
                title_ar="الدخول للجلسة ماحصلش",
                what_ar="حاولت أدخل بالبيانات اللي بعتها، والدخول مافشلش: %s" % (
                    auth_result.get("note") or "سبب غير معروف"),
                why_ar="من غير جلسة، الفحص ده بيغطي الصفحات العامة بس. الصفحات اللي ورا "
                       "الدخول ماتفحصتش.",
                fix_ar="اتأكد من اسم المستخدم وكلمة السر أو الكوكي، وأعد الفحص.",
                evidence="mode=%s · cookies=%s" % (auth_result.get("mode"),
                                                   auth_result.get("cookies")),
                url=scope.base_url, confidence="confirmed"))
        else:
            out.append(Finding(
                check="session", severity="info",
                title_ar="الفحص دخل بجلسة",
                what_ar="الفحص اشتغل بجلسة (%s) وشاف %d صفحة، منها %d صفحة مش بتفتح من "
                        "غير الجلسة." % (auth_result.get("mode"), len(pages), len(protected)),
                why_ar="من غير الجلسة الصفحات دي كانت هتفضل مخفية عن الفحص، وأغلب "
                       "المشاكل الحقيقية بتكون جوه لوحة الإدارة أو حساب المستخدم.",
                fix_ar="سيب الفحص بيدخل بالجلسة كل مرة، وخلي الحساب اللي بيدخل حساب "
                       "مخصص للفحص بصلاحيات محدودة.",
                evidence="صفحات: %d · محمية: %d · ملفات JS: %d · روابط بمتغيرات: %d" % (
                    len(pages), len(protected), len(crawl.get("js") or []),
                    len(crawl.get("params") or [])),
                url=scope.base_url, confidence="confirmed",
                extra={"protected": ",".join(protected[:3])}))
    return out
