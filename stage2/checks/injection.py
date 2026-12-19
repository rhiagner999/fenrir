"""SQL injection proof, kept on the safe side of the line.

What this does:
  * finds same-host URLs that actually carry query parameters (one GET of the
    page plus a regex over its links),
  * runs sqlmap on at most two parameters with level 1, risk 1 and only the
    boolean/error techniques,
  * stops sqlmap the moment it confirms injection, so the target is not
    enumerated and the scan does not sit there for minutes.

What this never does, and asserts in code before every run: no --dump, no
--os-shell, no --file-write/--file-read, no --sql-query, no --forms crawl, no
risk 2 or 3, no level above 1. Those are the flags that turn a proof into an
extraction or a write, and none of them belong in a scan that only has to show
the hole exists.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from ..model import Finding, Scope
from ..webclient import BudgetExhausted, Client, OutOfScope

FORBIDDEN_FLAGS = (
    "--dump", "--dump-all", "--os-shell", "--os-pwn", "--os-cmd", "--sql-shell",
    "--sql-query", "--file-read", "--file-write", "--file-dest", "--udf-inject",
    "--forms", "--crawl", "--risk=2", "--risk=3", "--level=2", "--level=3",
    "--level=4", "--level=5", "--tamper",
)

_LINK = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.I)
HIT_RE = re.compile(
    r"(appears to be '.*' injectable|is vulnerable|Parameter: .*\((GET|POST)\))", re.I)


def discover_param_urls(scope: Scope, client: Client, max_urls: int = 12) -> List[str]:
    """Same-host URLs with a query string, from the page the scan already fetched."""
    urls: List[str] = []
    seen = set()
    try:
        r = client.get("/", follow_redirects=2)
    except (BudgetExhausted, OutOfScope):
        return urls
    except Exception:
        return urls
    for m in _LINK.finditer(r.text[:200000]):
        href = m.group(1).strip()
        if "?" not in href:
            continue
        absolute = href if href.startswith("http") else scope.base_url.rstrip("/") + (
            href if href.startswith("/") else "/" + href)
        parts = urlsplit(absolute)
        if parts.hostname and parts.hostname.lower() != scope.host:
            continue
        if not parse_qsl(parts.query, keep_blank_values=True):
            continue
        key = parts.path + "?" + parts.query
        if key in seen:
            continue
        seen.add(key)
        urls.append("%s://%s%s?%s" % (parts.scheme or "https", parts.netloc, parts.path, parts.query))
        if len(urls) >= max_urls:
            break
    return urls


def _assert_safe(cmd: List[str]) -> None:
    joined = " ".join(cmd).lower()
    for flag in FORBIDDEN_FLAGS:
        if flag in joined:
            raise ValueError("رفضت تشغيل sqlmap بعلم ممنوع: %s" % flag)


def _parse(output: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    param = re.search(r"Parameter:\s*([^\s(]+)\s*\(([^)]+)\)", output)
    typ = re.search(r"Type:\s*(.+)", output)
    payload = re.search(r"Payload:\s*(.+)", output)
    if not param:
        return None, None, None
    return ("%s (%s)" % (param.group(1), param.group(2)),
            typ.group(1).strip() if typ else "",
            payload.group(1).strip() if payload else "")


def run_sqlmap(scope: Scope, url: str, sqlmap_bin: str,
               timeout: int = 75, log=None) -> Optional[Finding]:
    if not sqlmap_bin or not os.path.exists(sqlmap_bin):
        return None
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return None
    name = pairs[0][0]
    workdir = tempfile.mkdtemp(prefix="fenrir-sqlmap-")
    cmd = [
        sqlmap_bin,
        "-u", url,
        "--batch",
        "--level=1", "--risk=1",
        "--technique=BE",
        "--threads=1", "--timeout=10", "--retries=1",
        "--flush-session", "--disable-coloring", "--no-cast",
        "--user-agent", scope.user_agent,
        "--output-dir", workdir,
    ]
    _assert_safe(cmd)
    if log:
        log("stage2", "$ sqlmap -u %s (level 1, risk 1, boolean/error only)" % (
            parts.path + "?" + parts.query))

    # Stream the output and stop the moment it confirms injection. sqlmap keeps
    # enumerating after that point, which is time we do not need and load the
    # target does not need either.
    hit = ""
    out: List[str] = []
    started = time.time()
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        assert proc.stdout is not None
        for line in proc.stdout:
            out.append(line.rstrip("\n"))
            if HIT_RE.search(line):
                hit = line.strip()
                break
            if time.time() - started > timeout:
                break
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    except Exception as exc:
        if log:
            log("stage2", "sqlmap فشل: %s" % exc)
        return None
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if not hit:
        if log:
            log("stage2", "sqlmap: مفيش حقن في %s (%.0fs)" % (name, time.time() - started))
        return None

    parameter, typ, payload = _parse("\n".join(out))
    parameter = parameter or name
    if not typ:
        m = re.search(r"appears to be '([^']+)' injectable", hit)
        if m:
            typ = m.group(1)
    if log:
        log("stage2", "sqlmap: %s قابلة للحقن (%s)" % (parameter, typ or "؟"))

    ev = "sqlmap · %s -> Parameter: %s" % (parts.path, parameter)
    if typ:
        ev += " · Type: %s" % typ
    if payload:
        ev += " · Payload: %s" % payload[:180]
    if hit:
        ev += " · %s" % hit[:150]
    return Finding(
        check="injection",
        severity="critical",
        title_ar="حقن SQL متأكد — المتغير %s" % name,
        what_ar="sqlmap أكّد إن المتغير %s في %s قابل للحقن (%s)." % (
            parameter, parts.path, typ or "نوع غير محدد"),
        why_ar="الحقن معناه إن مدخل من المتصفح بيوصل لقاعدة البيانات كأمر. "
               "ده بيسمح بقراءة كل الجداول، وفي حالات كتير بتعديلها أو تنفيذ أوامر على السيرفر.",
        fix_ar="استخدم استعلامات مُعاملة (prepared statements) لكل مدخل، وامنع صلاحيات "
               "الكتابة عن حساب قاعدة البيانات اللي التطبيق بيستخدمه.",
        evidence=ev,
        url=url,
        confidence="confirmed",
        extra={"parameter": name, "technique": typ or ""})


def run(scope: Scope, client: Client, sqlmap_bin: str,
        max_params: int = 2, log=None) -> List[Finding]:
    findings: List[Finding] = []
    urls = discover_param_urls(scope, client)
    if not urls:
        if log:
            log("stage2", "مفيش روابط فيها متغيرات — فحص الحقن اتخطى.")
        return findings
    if log:
        log("stage2", "روابط فيها متغيرات: %d" % len(urls))
    if not sqlmap_bin:
        if log:
            log("stage2", "sqlmap مش متثبت — فحص الحقن اتخطى.")
        return findings
    seen = set()
    for url in urls[:max_params]:
        if scope.expired() or scope.stopped():
            break
        key = urlsplit(url).path
        if key in seen:
            continue
        f = run_sqlmap(scope, url, sqlmap_bin,
                       timeout=int(min(75, max(15, scope.remaining_time()))), log=log)
        if f:
            seen.add(key)
            findings.append(f)
    return findings
