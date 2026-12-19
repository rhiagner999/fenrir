#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
فاحص (Fahis) — أداة فحص أمني عامة لأي موقع.

الاستخدام:
    python3 fahis.py example.com
    python3 fahis.py https://example.com --out report.html
    python3 fahis.py example.com --no-paths        (من غير فحص المسارات)

بايثون 3 قياسي فقط. مفيش مكتبات خارجية، مفيش حسابات، مفيش مفاتيح.
الفحص قراءة بس (GET/HEAD)، غير تدميري، وبفاصل زمني بين الطلبات.

ملحوظة: الأداة مش بتخترق ومش بتكسر أي حاجة. هي بتشوف اللي الموقع بيقوله
للعامة عن نفسه، وبتطلّع تقرير عربي يقول إيه اللي ناقص وليه مهم وإزاي يتصلح.
"""

import argparse
import datetime
import html
import json
import os
import random
import re
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning)

TOOL_NAME = "فاحص"
TOOL_SLUG = "fahis"
TOOL_VERSION = "1.0"
USER_AGENT = ("Mozilla/5.0 (compatible; FahisScanner/1.0; "
              "+security-header-check; polite single-request-per-second)")
TIMEOUT = 12
DELAY = 1.0

ACCENT = "#0f766e"
ACCENT_SOFT = "#e6f4f1"

# مسارات معروفة بس، قليلة ومحددة. الفحص بالكود بس (status code) من غير أي استغلال.
SENSITIVE_PATHS = [
    ("/.git/HEAD", "مستودع Git مكشوف"),
    ("/.env", "ملف متغيّرات البيئة"),
    ("/.DS_Store", "ملف ماك مكشوف"),
    ("/server-status", "صفحة حالة السيرفر"),
    ("/phpinfo.php", "صفحة معلومات PHP"),
    ("/backup.zip", "نسخة احتياطية"),
    ("/wp-login.php", "لوحة ووردبريس"),
    ("/actuator/env", "نقطة Spring Actuator"),
    ("/.well-known/security.txt", "ملف تواصل أمني"),
    ("/robots.txt", "ملف robots"),
]

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "high"),
    ("content-security-policy", "CSP", "high"),
    ("x-content-type-options", "X-Content-Type-Options", "medium"),
    ("x-frame-options", "X-Frame-Options", "medium"),
    ("referrer-policy", "Referrer-Policy", "low"),
    ("permissions-policy", "Permissions-Policy", "low"),
    ("cross-origin-opener-policy", "COOP", "low"),
    ("cross-origin-resource-policy", "CORP", "low"),
]


# --------------------------------------------------------------------------
# أدوات صغيرة
# --------------------------------------------------------------------------

AR_MONTHS = ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو",
             "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"]


def ar_date(dt):
    hour = dt.hour % 12 or 12
    suffix = "ص" if dt.hour < 12 else "م"
    return "%d %s %d — %d:%02d %s" % (dt.day, AR_MONTHS[dt.month - 1], dt.year,
                                      hour, dt.minute, suffix)


def e(text):
    """تهريب HTML."""
    return html.escape(str(text if text is not None else ""), quote=True)


def clean_host(target):
    """يطلع الاسم النضيف من أي مدخل: دومين، لينك، أو لينك بمسار."""
    t = (target or "").strip()
    if not t:
        raise SystemExit("لازم تكتب دومين، مثال: python3 fahis.py example.com")
    if "://" not in t:
        t = "https://" + t
    p = urllib.parse.urlsplit(t)
    host = p.hostname or ""
    if not host:
        raise SystemExit("مش قادر أقرا الدومين من: %s" % target)
    if host.startswith("www."):
        bare = host[4:]
    else:
        bare = host
    return bare.lower(), host.lower()


def is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return ":" in host


# --------------------------------------------------------------------------
# DNS: عميل صغير فوق UDP (بايثون القياسي مفيهوش استعلام TXT/MX/NS)
# --------------------------------------------------------------------------

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def _resolvers():
    out = []
    try:
        with open("/etc/resolv.conf", "r") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    out.append(parts[1])
    except OSError:
        pass
    for fallback in ("1.1.1.1", "8.8.8.8"):
        if fallback not in out:
            out.append(fallback)
    return out[:3]


def _encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        try:
            raw = label.encode("idna")
        except UnicodeError:
            raw = label.encode("utf-8")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _read_name(data, off):
    labels = []
    ret = None
    hops = 0
    while True:
        if off >= len(data):
            return ".".join(labels), off
        ln = data[off]
        if ln & 0xC0 == 0xC0:
            ptr = struct.unpack("!H", data[off:off + 2])[0] & 0x3FFF
            if ret is None:
                ret = off + 2
            off = ptr
            hops += 1
            if hops > 20:
                return ".".join(labels), (ret if ret is not None else off)
            continue
        if ln == 0:
            off += 1
            break
        off += 1
        labels.append(data[off:off + ln].decode("utf-8", "replace"))
        off += ln
    return ".".join(labels), (ret if ret is not None else off)


def _dns_tcp(packet, server, timeout):
    """إعادة السؤال على TCP لو رد UDP اتقص (TC flag)."""
    try:
        sock = socket.create_connection((server, 53), timeout=timeout)
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        head = sock.recv(2)
        if len(head) < 2:
            return b""
        want = struct.unpack("!H", head)[0]
        buf = b""
        while len(buf) < want:
            chunk = sock.recv(want - len(buf))
            if not chunk:
                break
            buf += chunk
        sock.close()
        return buf
    except OSError:
        return b""


def dns_query(name, qtype, timeout=5.0):
    """يرجع ليستة (type, value) أو [] لو فشل."""
    qt = QTYPES[qtype]
    tid = random.randint(0, 0xFFFF)
    packet = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qt, 1)
    for server in _resolvers():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(65535)
            sock.close()
        except OSError:
            continue
        if len(data) > 12 and (struct.unpack("!H", data[2:4])[0] & 0x0200):
            tcp = _dns_tcp(packet, server, timeout)
            if tcp:
                data = tcp
        try:
            rid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
            if rid != tid:
                continue
            off = 12
            for _ in range(qd):
                _, off = _read_name(data, off)
                off += 4
            out = []
            for _ in range(an):
                _, off = _read_name(data, off)
                rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                rdata = data[off:off + rdlen]
                if rtype == 16:
                    parts, i = [], 0
                    while i < len(rdata):
                        ln = rdata[i]
                        parts.append(rdata[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                        i += 1 + ln
                    out.append(("TXT", "".join(parts)))
                elif rtype == 15:
                    pref = struct.unpack("!H", rdata[:2])[0]
                    nm, _ = _read_name(data, off + 2)
                    out.append(("MX", "%d %s" % (pref, nm)))
                elif rtype in (2, 5):
                    nm, _ = _read_name(data, off)
                    out.append(("NS" if rtype == 2 else "CNAME", nm))
                elif rtype == 1 and rdlen == 4:
                    out.append(("A", socket.inet_ntoa(rdata)))
                elif rtype == 28 and rdlen == 16:
                    out.append(("AAAA", socket.inet_ntop(socket.AF_INET6, rdata)))
                elif rtype == 257:
                    taglen = rdata[0]
                    tag = rdata[1:1 + taglen].decode("ascii", "replace")
                    val = rdata[2 + taglen:].decode("utf-8", "replace")
                    out.append(("CAA", "%s %s" % (tag, val)))
                off += rdlen
            return out
        except (struct.error, IndexError):
            continue
    return []


# --------------------------------------------------------------------------
# HTTP: طلب واحد لكل حاجة، من غير متابعة تلقائية للتحويلات
# --------------------------------------------------------------------------

import http.client


class Response:
    def __init__(self):
        self.ok = False
        self.status = None
        self.reason = ""
        self.headers = []          # [(name_lower, value)]
        self.body = b""
        self.url = ""
        self.error = ""
        self.elapsed = 0.0
        self.tls = None

    def header(self, name):
        for k, v in self.headers:
            if k == name.lower():
                return v
        return None

    def header_all(self, name):
        return [v for k, v in self.headers if k == name.lower()]


def make_context(verify=True):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(url, method="GET", read_limit=150000, ctx=None, timeout=TIMEOUT):
    """طلب واحد. بيرجع Response دايمًا، حتى لو فشل."""
    r = Response()
    r.url = url
    started = time.time()
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = parts.port
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(host, port or 443, timeout=timeout,
                                           context=ctx or make_context())
    else:
        conn = http.client.HTTPConnection(host, port or 80, timeout=timeout)
    try:
        conn.request(method, path, headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "ar,en;q=0.8",
            "Connection": "close",
        })
        resp = conn.getresponse()
        r.status = resp.status
        r.reason = resp.reason or ""
        r.headers = [(k.lower(), v) for k, v in resp.getheaders()]
        r.ok = True
        if method != "HEAD":
            r.body = resp.read(read_limit)
        if parts.scheme == "https":
            try:
                sock = conn.sock
                cert = sock.getpeercert()
                r.tls = {
                    "cert": cert,
                    "version": sock.version(),
                    "cipher": (sock.cipher() or ("", "", 0))[0],
                }
            except (AttributeError, ValueError, OSError):
                r.tls = None
    except ssl.SSLCertVerificationError as exc:
        r.error = "شهادة TLS مرفوضة: %s" % exc.verify_message
    except ssl.SSLError as exc:
        r.error = "خطأ TLS: %s" % (exc.reason or exc)
    except socket.timeout:
        r.error = "الموقع ماردّش في %d ثانية" % timeout
    except socket.gaierror:
        r.error = "الدومين مش بيتحلّ لـ IP (مفيش DNS)"
    except (http.client.HTTPException, ConnectionError, OSError) as exc:
        r.error = "%s: %s" % (type(exc).__name__, exc)
    finally:
        r.elapsed = round(time.time() - started, 2)
        try:
            conn.close()
        except Exception:
            pass
    return r


# --------------------------------------------------------------------------
# TLS: إصدار البروتوكول، الشهادة، والصلاحية
# --------------------------------------------------------------------------

def tls_probe(host, port=443, probe_timeout=6):
    """يفحص إصدارات TLS المدعومة والشهادة. بيرجع dict."""
    out = {"cert": None, "versions": {}, "cipher": None, "error": ""}
    combos = [
        ("TLS 1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
        ("TLS 1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ("TLS 1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
    ]
    for label, ver in combos:
        if ver is None:
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = ver
                ctx.maximum_version = ver
            except (ValueError, ssl.SSLError):
                continue
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
            except ssl.SSLError:
                pass
            with socket.create_connection((host, port), timeout=probe_timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    out["versions"][label] = True
                    if out["cipher"] is None:
                        out["cipher"] = (tls.cipher() or ("", "", 0))[0]
        except (ssl.SSLError, OSError, ValueError):
            out["versions"][label] = False
    # الشهادة بتحقّق كامل
    try:
        ctx = make_context()
        with socket.create_connection((host, port), timeout=probe_timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                out["cert"] = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        out["error"] = "الشهادة مش موثوقة: %s" % exc.verify_message
    except (ssl.SSLError, OSError) as exc:
        out["error"] = out["error"] or ("تعذّر فحص الشهادة: %s" % exc)
    return out


def parse_cert(cert):
    """يحوّل شهادة SSL اللي بايثون بيرجعها لقاموس مقروء."""
    info = {"subject": "", "issuer": "", "not_before": None, "not_after": None,
            "days_left": None, "san": [], "serial": ""}
    if not cert:
        return info
    for rdn in cert.get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                info["subject"] = val
    for rdn in cert.get("issuer", ()):
        for key, val in rdn:
            if key == "organizationName":
                info["issuer"] = val
            elif key == "commonName" and not info["issuer"]:
                info["issuer"] = val
    fmt = "%b %d %H:%M:%S %Y %Z"
    try:
        info["not_before"] = datetime.datetime.strptime(cert["notBefore"], fmt)
        info["not_after"] = datetime.datetime.strptime(cert["notAfter"], fmt)
        delta = info["not_after"] - datetime.datetime.utcnow()
        info["days_left"] = delta.days
    except (KeyError, ValueError):
        pass
    info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    info["serial"] = cert.get("serialNumber", "")
    return info


# --------------------------------------------------------------------------
# بناء النتائج
# --------------------------------------------------------------------------

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3, "good": 4}
SEV_PENALTY = {"high": 22, "medium": 13, "low": 6, "info": 0, "good": 0}
SEV_LABEL = {
    "high": "خطير",
    "medium": "متوسط",
    "low": "منخفض",
    "info": "معلومة",
    "good": "سليم",
}
AREA_LABEL = {
    "headers": "ترويسات الأمان",
    "tls": "شهادة TLS",
    "cookies": "الكوكيز",
    "paths": "المسارات المكشوفة",
    "dns": "إعدادات DNS",
    "https": "التحويل لـ HTTPS",
}


def finding(area, severity, title, what, why, fix, evidence="", snippet="", ltr=""):
    return {"area": area, "severity": severity, "title": title,
            "what": what, "why": why, "fix": fix, "evidence": evidence,
            "snippet": snippet, "ltr": ltr}


def grade_from_score(score):
    if score >= 90:
        return "A", "ممتاز"
    if score >= 80:
        return "B", "جيد"
    if score >= 70:
        return "C", "مقبول"
    if score >= 55:
        return "D", "ضعيف"
    if score >= 35:
        return "E", "ضعيف جدًا"
    return "F", "خطر"


def area_score(findings):
    score = 100
    for f in findings:
        score -= SEV_PENALTY.get(f["severity"], 0)
    return max(0, min(100, score))


# --------------------------------------------------------------------------
# 1) ترويسات الأمان
# --------------------------------------------------------------------------

def check_headers(resp):
    out = []
    h = resp.header
    for name, label, sev in SECURITY_HEADERS:
        val = h(name)
        if not val:
            out.append(finding(
                "headers", sev, "ترويسة %s مش موجودة" % label,
                "الموقع بيرد على المتصفح من غير ترويسة %s." % label,
                header_why(name),
                header_fix(name),
                "%s → الترويسة غايبة من الرد" % resp.url,
                header_code(name)))
            continue
        note = header_quality(name, val)
        if note:
            out.append(finding("headers", note[0], note[1], note[2], note[3], note[4], val[:300]))
        else:
            out.append(finding("headers", "good", "ترويسة %s مضبوطة" % label,
                               "الترويسة موجودة وبقيمة سليمة.", "مفيش حاجة تتعمل هنا.",
                               "سيبها زي ما هي.", val[:300]))
    # ترويسات بتفشي معلومات
    for name, label in (("server", "Server"), ("x-powered-by", "X-Powered-By"),
                        ("x-aspnet-version", "X-AspNet-Version"),
                        ("x-generator", "X-Generator")):
        val = h(name)
        if val:
            out.append(finding(
                "headers", "low", "ترويسة %s بتفشي نوع السيرفر" % label,
                "الموقع بيقول للمتصفح إنه شغال بـ: %s." % val,
                "المهاجم بيستغل المعلومة دي إنه يعرف نسخة السيرفر أو الإطار "
                "ويدوّر على ثغرة معروفة فيها، بدل ما يخمّن.",
                "شيل الترويسة أو خليها عامة من إعدادات السيرفر أو الـ CDN.",
                "%s: %s" % (label, val)))
    return out


def header_why(name):
    return {
        "strict-transport-security": "من غيرها المتصفح ممكن يتكلم مع الموقع على HTTP عادي "
            "مرة واحدة، واللي في الشبكة يقدر يقرا الجلسة أو يعدّلها (هجوم الرجل في النص).",
        "content-security-policy": "من غيرها أي سكربت يتحقن في الصفحة (XSS) بيشتغل بكل "
            "صلاحيات الصفحة، فيقدر يقرا الكوكيز ويسرق الحساب.",
        "x-content-type-options": "من غيرها المتصفح ممكن يخمّن نوع الملف غلط ويشغّل ملف "
            "مرفوع كأنه سكربت (MIME sniffing).",
        "x-frame-options": "من غيرها حد يقدر يحط موقعك جوه إطار في صفحته ويخدع "
            "المستخدم يضغط على حاجة مش شايفها (Clickjacking).",
        "referrer-policy": "من غيرها اللينك اللي بيخرج من موقعك بياخد معاه عنوان الصفحة "
            "الكاملة، واللي ممكن يكون فيه توكن أو بيانات داخلية.",
        "permissions-policy": "من غيرها أي كود في الصفحة يقدر يطلب كاميرا أو ميكروفون "
            "أو موقع المستخدم من غير ما تحدده أنت.",
        "cross-origin-opener-policy": "من غيرها صفحة تانية تقدر تفتح موقعك في تاب "
            "وتتحكم فيه أو تقرا منه (Spectre وغيره).",
        "cross-origin-resource-policy": "من غيرها مواقع تانية تقدر تحمّل ملفاتك "
            "وتستخدمها في صفحاتها.",
    }.get(name, "الترويسة دي بتقلل مساحة الهجوم على المتصفح.")


def header_fix(name):
    return {
        "strict-transport-security": "خلّي السيرفر يبعت الترويسة دي على كل رد HTTPS، بمدة سنة على الأقل، "
            "وتأكد إن الموقع شغال HTTPS قبل ما تفعّلها.",
        "content-security-policy": "ابدأ بسياسة مرنة وبعدين ضيّقها على قد ما تحتاج. "
            "لو خايف تكسر حاجة، ابعت Content-Security-Policy-Report-Only الأول وشوف التقارير.",
        "x-content-type-options": "ضيف الترويسة دي في إعدادات السيرفر أو الـ CDN.",
        "x-frame-options": "ضيف الترويسة دي، أو استخدم frame-ancestors في CSP.",
        "referrer-policy": "ضيف الترويسة دي عشان العنوان الكامل ميتسربش لمواقع تانية.",
        "permissions-policy": "حدد الصلاحيات اللي مش محتاجها إنها مقفولة.",
        "cross-origin-opener-policy": "ضيف الترويسة دي لعزل صفحتك عن أي صفحة تانية.",
        "cross-origin-resource-policy": "ضيف الترويسة دي عشان مواقع تانية متقدرش تحمّل ملفاتك.",
    }.get(name, "ضيف الترويسة دي في إعدادات السيرفر أو الـ CDN.")


def header_code(name):
    return {
        "strict-transport-security": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "content-security-policy": "Content-Security-Policy: default-src 'self'",
        "x-content-type-options": "X-Content-Type-Options: nosniff",
        "x-frame-options": "X-Frame-Options: SAMEORIGIN",
        "referrer-policy": "Referrer-Policy: strict-origin-when-cross-origin",
        "permissions-policy": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        "cross-origin-opener-policy": "Cross-Origin-Opener-Policy: same-origin",
        "cross-origin-resource-policy": "Cross-Origin-Resource-Policy: same-origin",
    }.get(name, "")


def header_quality(name, val):
    """لو القيمة موجودة بس ضعيفة، بيرجع (severity, title, what, why, fix) وإلا None."""
    v = val.lower()
    if name == "strict-transport-security":
        m = re.search(r"max-age\s*=\s*(\d+)", v)
        if not m:
            return ("medium", "HSTS من غير max-age", "الترويسة موجودة بس مفيهاش مدة.",
                    "من غير max-age المتصفح مش هيعرف يفتكر إن الموقع HTTPS بس.",
                    "حدد مدة: max-age=31536000")
        age = int(m.group(1))
        if age < 15552000:
            return ("low", "مدة HSTS قصيرة", "المدة المحددة %d ثانية (أقل من 180 يوم)." % age,
                    "مدة قصيرة معناها إن الحماية بتنتهي بسرعة، وأول طلب بعدها ممكن يكون HTTP.",
                    "ارفعها لـ max-age=31536000; includeSubDomains")
    if name == "content-security-policy":
        if "unsafe-inline" in v and "unsafe-eval" in v:
            return ("medium", "CSP بتسمح بـ unsafe-inline و unsafe-eval",
                    "السياسة موجودة بس بتفتح الباب للسكربتات المضمّنة والتقييم الديناميكي.",
                    "الاستثناءين دول بيرجّعوا الحماية من XSS لطريقة قديمة سهلة التحايل.",
                    "شيل unsafe-eval، واستبدل unsafe-inline بـ nonce أو hash.")
        if "unsafe-inline" in v:
            return ("low", "CSP بتسمح بـ unsafe-inline",
                    "السياسة موجودة بس بتسمح بسكربتات مضمّنة في الصفحة.",
                    "لو حد حقن سكربت في الصفحة، CSP مش هتمنعه.",
                    "استبدل unsafe-inline بـ nonce لكل سكربت.")
        if "default-src" not in v and "script-src" not in v:
            return ("low", "CSP من غير default-src أو script-src",
                    "السياسة مش بتحدد مصدر السكربتات.",
                    "من غير تحديد المصدر، الجزء الأهم في CSP مش شغال.",
                    "ضيف default-src 'self' كأساس.")
    if name == "x-frame-options":
        if v.strip() not in ("deny", "sameorigin"):
            return ("medium", "قيمة X-Frame-Options غير سليمة",
                    "القيمة الحالية: %s." % val, "القيمة دي مش بتمنع التأطير بشكل موثوق.",
                    "استخدم SAMEORIGIN أو DENY.")
    if name == "referrer-policy":
        if "unsafe-url" in v:
            return ("medium", "Referrer-Policy بتفشي العنوان الكامل",
                    "السياسة unsafe-url بتبعت العنوان الكامل لأي موقع تاني.",
                    "العنوان ممكن يكون فيه توكن أو معرّف جلسة، وبكده يتسرب لموقع خارجي.",
                    "استخدم strict-origin-when-cross-origin.")
    return None


# --------------------------------------------------------------------------
# 2) الكوكيز
# --------------------------------------------------------------------------

def check_cookies(resp):
    out = []
    raw = resp.header_all("set-cookie")
    if not raw:
        out.append(finding("cookies", "good", "الموقع مش بيحط كوكيز في الصفحة دي",
                           "مفيش Set-Cookie في الرد.", "مفيش كوكي يتسرب، فمفيش حاجة تتعمل.",
                           "لو هتحط كوكيز بعدين، خليها Secure و HttpOnly و SameSite."))
        return out
    for item in raw:
        name = item.split("=", 1)[0].strip() or "(بدون اسم)"
        low = item.lower()
        missing = []
        if "secure" not in low:
            missing.append("Secure")
        if "httponly" not in low:
            missing.append("HttpOnly")
        if "samesite" not in low:
            missing.append("SameSite")
        if not missing:
            out.append(finding("cookies", "good", "كوكي %s عليها كل الأعلام" % name,
                               "Secure و HttpOnly و SameSite موجودين.",
                               "الكوكي دي محمية من القراءة بالسكربت ومن الإرسال على HTTP.",
                               "سيبها زي ما هي.", item[:200]))
            continue
        session_like = any(k in name.lower() for k in (
            "sess", "sid", "auth", "token", "login", "jwt", "csrf", "remember", "user"))
        if ("Secure" in missing or "HttpOnly" in missing) and session_like:
            sev = "high"
        elif "Secure" in missing:
            sev = "medium"
        elif "HttpOnly" in missing:
            sev = "low"
        else:
            sev = "low"
        why_bits = []
        if "Secure" in missing:
            why_bits.append("من غير Secure الكوكي ممكن تتبعت على HTTP وتتقرا في الشبكة.")
        if "HttpOnly" in missing:
            why_bits.append("من غير HttpOnly أي سكربت في الصفحة يقدر يقراها، وده بيسهّل سرقة الجلسة.")
        if "SameSite" in missing:
            why_bits.append("من غير SameSite المتصفح بيبعتها مع طلبات جاية من مواقع تانية (CSRF).")
        out.append(finding(
            "cookies", sev, "كوكي %s ناقصة: %s" % (name, " و ".join(missing)),
            "الكوكي دي بتتبعت من غير الأعلام: %s." % " و ".join(missing),
            " ".join(why_bits),
            "حط الأعلام الناقصة على الكوكي في السيرفر.",
            item[:200],
            snippet="Set-Cookie: %s=...; Secure; HttpOnly; SameSite=Lax" % name))
    return out


# --------------------------------------------------------------------------
# 3) التحويل لـ HTTPS
# --------------------------------------------------------------------------

def check_https_redirect(host, https_resp):
    out = []
    http_resp = http_get("http://%s/" % host, method="HEAD")
    time.sleep(DELAY)
    loc = (http_resp.header("location") or "")
    code = http_resp.status
    if not http_resp.ok:
        out.append(finding("https", "low", "مش قادر أتأكد من التحويل لـ HTTPS",
                           "طلب HTTP فشل: %s." % (http_resp.error or "بدون رد"),
                           "من غير التحويل، أول زيارة ممكن تكون على HTTP مكشوفة.",
                           "اتأكد إن السيرفر بيوجّه كل طلبات HTTP لـ HTTPS.",
                           http_resp.error))
        return out
    if code in (301, 302, 307, 308) and loc.lower().startswith("https://"):
        out.append(finding("https", "good", "HTTP بيحوّل لـ HTTPS",
                           "الرد %d بيوجّه لـ %s." % (code, loc[:120]),
                           "الزيارة الأولى بتوصل مشفّرة، فمفيش فرصة لاعتراضها.",
                           "سيب التحويل زي ما هو، والأفضل 301 دائم.", "HTTP %d → %s" % (code, loc[:120])))
    else:
        out.append(finding("https", "high", "HTTP مش بيحوّل لـ HTTPS",
                           "طلب http://%s/ رد بـ %s من غير تحويل لـ HTTPS." % (host, code or "بدون رد"),
                           "معناها إن حد يقدر يفتح الموقع على HTTP مكشوف، ويقرا أو يعدّل "
                           "اللي ماشي بين المستخدم والموقع، حتى لو HTTPS شغال.",
                           "خلّي السيرفر يرجّع 301 لكل طلب HTTP على نفس الدومين.",
                           "HTTP %s" % (code or "no response")))
    return out


# --------------------------------------------------------------------------
# 4) شهادة TLS
# --------------------------------------------------------------------------

def check_tls(host, probe, meta_cert_invalid=""):
    out = []
    info = parse_cert(probe.get("cert"))
    versions = probe.get("versions", {})
    if probe.get("error") or meta_cert_invalid:
        msg = probe.get("error") or meta_cert_invalid
        low = msg.lower()
        if "expired" in low or "انتهت" in msg:
            title = "شهادة TLS منتهية"
            fix = "جدّد الشهادة فورًا، والأفضل تجديد تلقائي (Let's Encrypt)."
        elif "self-signed" in low or "self signed" in low:
            title = "شهادة موقّعة ذاتيًا"
            fix = "استخدم شهادة من جهة إصدار موثوقة (Let's Encrypt مجانية)."
        elif "hostname" in low or "match" in low or "مطابق" in msg:
            title = "اسم الشهادة مش مطابق للدومين"
            fix = "اطلب شهادة تغطي الدومين ده بالظبط، أو ضيفه كاسم بديل (SAN)."
        else:
            title = "مشكلة في شهادة TLS"
            fix = "جدّد الشهادة من مزوّدها وتأكد إن السلسلة كاملة."
        out.append(finding("tls", "high", title, msg,
                           "المتصفح بيحذّر المستخدم أو بيمنع الدخول، وأي حد في الشبكة "
                           "يقدر يستغل التحذير ده أو يعترض الاتصال.",
                           fix, msg))
    if info["days_left"] is not None:
        if info["days_left"] < 0:
            out.append(finding("tls", "high", "الشهادة منتهية",
                               "انتهت من %d يوم." % abs(info["days_left"]),
                               "المتصفح بيمنع الدخول أو بيحذّر، والزيارات بتقع.",
                               "جدّدها فورًا، والأفضل تجديد تلقائي (Let's Encrypt).",
                               str(info["not_after"])))
        elif info["days_left"] < 14:
            out.append(finding("tls", "medium", "الشهادة هتنتهي قريب",
                               "باقي %d يوم على الانتهاء." % info["days_left"],
                               "لو التجديد فشل، الموقع هيقف للمستخدمين.",
                               "اتأكد إن التجديد التلقائي شغال.", str(info["not_after"])))
        elif info["days_left"] < 30:
            out.append(finding("tls", "low", "الشهادة قربت تنتهي",
                               "باقي %d يوم." % info["days_left"],
                               "وقت كافي بس محتاج مراجعة إن التجديد شغال.",
                               "راجع إعداد التجديد التلقائي.", str(info["not_after"])))
        else:
            out.append(finding("tls", "good", "الشهادة سارية",
                               "باقي %d يوم على الانتهاء، والمُصدِر: %s." % (
                                   info["days_left"], info["issuer"] or "غير معروف"),
                               "الاتصال مشفّر وشهادة موثوقة، فالمتصفح مش هيحذّر.",
                               "سيب التجديد التلقائي شغال.",
                               "ينتهي: %s" % info["not_after"]))
    for weak in ("TLS 1.0", "TLS 1.1"):
        if versions.get(weak):
            out.append(finding("tls", "medium", "السيرفر لسه بيقبل %s" % weak,
                               "الاتصال بـ %s نجح." % weak,
                               "الإصدارات دي مكسورة وممنوعة في المعايير الحديثة، "
                               "واللي على الشبكة يقدر يفكها.",
                               "اقفل %s من إعدادات السيرفر، واقبل TLS 1.2 و 1.3 بس." % weak,
                               "handshake ناجح على %s" % weak))
    if versions.get("TLS 1.3"):
        out.append(finding("tls", "good", "TLS 1.3 مدعوم", "الاتصال بـ TLS 1.3 نجح.",
                           "أحدث إصدار، أسرع وأأمن.", "سيب الدعم شغال.", "cipher: %s" % (probe.get("cipher") or "")))
    if info["san"]:
        out.append(finding("tls", "info", "أسماء الشهادة",
                           "الشهادة بتغطي: %s." % ", ".join(info["san"][:8]),
                           "لو في دومين مش في اللستة، المتصفح هيرفضه.",
                           "ضيف أي دومين جديد للشهادة قبل ما تستخدمه.",
                           ", ".join(info["san"][:12])))
    return out, info


# --------------------------------------------------------------------------
# 5) المسارات المكشوفة (بالكود بس)
# --------------------------------------------------------------------------

def path_confirm(path, body, ctype):
    """يتأكد إن الرد 200 فعلاً محتوى المسار ده، مش صفحة عامة أو 404 ناعم."""
    low = body[:60000].lower()
    if path == "/.git/HEAD":
        return b"ref:" in low[:400] or b"refs/heads" in low[:400]
    if path == "/.env":
        return bool(re.search(rb"(?m)^[A-Za-z_][A-Za-z0-9_]{2,}=", body[:20000]))
    if path == "/.DS_Store":
        return body[:8] in (b"\x00\x00\x00\x01Bud1", b"\x00\x00\x00\x01bud1") or low.startswith(b"\x00\x00\x00\x01")
    if path == "/server-status":
        return (b"apache server status" in low or b"requests currently being processed" in low
                or b"server status" in low[:2000])
    if path == "/phpinfo.php":
        return b"php version" in low or b"phpinfo()" in low
    if path == "/backup.zip":
        return body[:2] == b"PK" or "zip" in (ctype or "")
    if path == "/wp-login.php":
        return b"wp-login" in low or b"wordpress" in low[:4000]
    if path == "/actuator/env":
        return b"propertysources" in low or b"activeprofiles" in low
    if path == "/robots.txt":
        return b"user-agent" in low or b"disallow" in low
    if path == "/.well-known/security.txt":
        return b"contact:" in low
    return True


def follow_once(r, bare):
    """يتابع تحويل واحد جوه نفس الدومين، عشان نعرف الحالة الحقيقية للمسار."""
    loc = r.header("location") or ""
    if not loc:
        return r, False
    nxt = urllib.parse.urljoin(r.url, loc)
    if not same_site(nxt, bare):
        return r, False
    r2 = http_get(nxt)
    time.sleep(DELAY)
    return (r2, True) if r2.ok else (r, False)


def check_paths(base_url, host, bare):
    out = []
    base = base_url.rstrip("/")
    baseline = http_get(base + "/fahis-nonexistent-%d" % random.randint(1000, 9999), method="GET")
    time.sleep(DELAY)
    base_status = baseline.status
    base_len = len(baseline.body)
    base_head = baseline.body[:400]
    public_by_design = {"/robots.txt", "/.well-known/security.txt"}
    for path, label in SENSITIVE_PATHS:
        r = http_get(base + path, method="GET")
        time.sleep(DELAY)
        if not r.ok:
            continue
        moved = False
        if r.status in (301, 302, 303, 307, 308):
            r, moved = follow_once(r, bare)
        st = r.status
        ctype = r.header("content-type") or ""
        soft = (base_status == st and abs(len(r.body) - base_len) < max(200, int(base_len * 0.15))
                and r.body[:400] == base_head)
        confirmed = path_confirm(path, r.body, ctype)
        ev = "GET %s → %d%s · %d بايت · %s" % (
            path, st, " (بعد التحويل)" if moved else "", len(r.body),
            (ctype.split(";")[0] or "بدون نوع"))

        if path in public_by_design and st == 200 and confirmed:
            if path == "/robots.txt":
                out.append(finding("paths", "info", "ملف robots.txt متاح (طبيعي)",
                                   "الملف متاح للعامة وده المتوقع منه.",
                                   "الملف نفسه مش ثغرة، بس بيقول لأي حد المسارات اللي مش عايزها تتفحص، "
                                   "وده بيدل على أماكن ممكن تكون مثيرة للاهتمام.",
                                   "اتأكد إنك مش كاتب فيه مسارات إدارية أو داخلية.", ev, ltr=path))
            else:
                out.append(finding("paths", "good", "ملف security.txt موجود",
                                   "الملف متاح وفيه بيانات تواصل.", "ده بيقول للباحثين يبلّغوك إزاي.",
                                   "سيب الملف محدّث.", ev, ltr=path))
            continue

        if st == 200 and confirmed and not soft:
            out.append(finding("paths", "high", "%s متاح للعامة" % label,
                               "المسار %s بيرجع 200 ومحتواه مطابق لنوع الملف ده." % path,
                               "أي حد على الإنترنت يقدر يقرا المحتوى ده من غير تسجيل دخول. "
                               "الملفات دي عادة فيها كود أو أسرار أو نسخ احتياطية أو بيانات سيرفر.",
                               "اقفل المسار من إعدادات السيرفر أو الـ CDN، وامنع الوصول للملفات المخفية.",
                               ev, ltr=path))
        elif st == 200 and not confirmed:
            out.append(finding("paths", "info", "%s بيرد 200 بس المحتوى مش مطابق" % label,
                               "الرد 200 لكن محتواه مش شكل الملف ده، يعني غالبًا صفحة عامة أو 404 ناعم.",
                               "مش دليل على تسريب، بس بيلخبط الفحص الآلي وأي أداة تانية.",
                               "خلّي السيرفر يرجّع 404 حقيقي للمسارات اللي مش موجودة.", ev, ltr=path))
        elif st in (401, 403, 405, 406):
            out.append(finding("paths", "good", "%s مقفول" % label,
                               "المسار بيرجع %d." % st,
                               "الملف موجود بس مش متاح للعامة، وده الوضع الصح.",
                               "سيب الحماية زي ما هي.", ev, ltr=path))
        elif st in (301, 302, 307, 308) and not moved:
            out.append(finding("paths", "info", "%s بيحوّل" % label,
                               "الرد %d لـ %s." % (st, (r.header("location") or "")[:100]),
                               "مش مكشوف، بس التحويل مش إثبات إنه مقفول.",
                               "اتأكد إن الهدف كمان مش مكشوف.", ev, ltr=path))
        elif path == "/.well-known/security.txt" and st in (404, 410):
            out.append(finding("paths", "low", "مفيش ملف security.txt",
                               "/.well-known/security.txt بيرجع %d." % st,
                               "الملف اختياري، بس بيقول لأي حد لاقى ثغرة يبلّغك إزاي "
                               "بدل ما يستغلها أو ينشرها.",
                               "ضيف الملف فيه إيميل تواصل ومدة الرد.", ev, ltr=path))
    if base_status == 200:
        out.append(finding("paths", "info", "الموقع بيرد 200 على مسارات مش موجودة",
                           "مسار عشوائي بيرجع 200، وده بيخلّي فحص المسارات أقل دقة.",
                           "صفحة 404 حقيقية بتسهّل على المستخدم وعلى أي فحص.",
                           "خلّي السيرفر يرجّع 404 حقيقي للمسارات الغلط.",
                           "GET /fahis-nonexistent → 200"))
    return out


# --------------------------------------------------------------------------
# 6) DNS و SPF و DMARC
# --------------------------------------------------------------------------

def check_dns(bare, host):
    out = []
    details = {}
    a = dns_query(bare, "A")
    aaaa = dns_query(bare, "AAAA")
    details["A"] = [v for t, v in a]
    details["AAAA"] = [v for t, v in aaaa]
    if details["A"] or details["AAAA"]:
        out.append(finding("dns", "good", "الدومين بيتحلّ لعنوان",
                           "A: %s%s" % (", ".join(details["A"][:4]) or "مفيش",
                                        ("، AAAA: " + ", ".join(details["AAAA"][:3])) if details["AAAA"] else ""),
                           "من غير عنوان، مفيش موقع.", "سيب سجلات DNS زي ما هي.",
                           json.dumps(details["A"][:4])))
    else:
        out.append(finding("dns", "high", "الدومين مش بيتحلّ لعنوان",
                           "مفيش سجل A ولا AAAA.", "الموقع مش هيشتغل لأي حد.",
                           "ضيف سجل A أو AAAA عند مزوّد الدومين.", ""))
    ns = [v for t, v in dns_query(bare, "NS")]
    details["NS"] = ns
    if len(ns) >= 2:
        out.append(finding("dns", "good", "في أكتر من سيرفر أسماء",
                           "%d سيرفرات: %s" % (len(ns), ", ".join(ns[:4])),
                           "لو سيرفر وقع، التاني بيكمّل.", "سيبها زي ما هي.", ""))
    elif ns:
        out.append(finding("dns", "low", "سيرفر أسماء واحد بس",
                           "NS: %s" % ", ".join(ns), "لو وقع، الدومين كله بيقف.",
                           "ضيف سيرفر أسماء تاني عند مزوّد الدومين.", ""))
    mx = [v for t, v in dns_query(bare, "MX")]
    details["MX"] = mx
    txt = [v for t, v in dns_query(bare, "TXT")]
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    details["TXT"] = txt
    if spf:
        rec = spf[0]
        if "+all" in rec or " ?all" in rec:
            out.append(finding("dns", "high", "SPF بيسهّل انتحال الإيميل",
                               "السجل: %s" % rec[:200],
                               "أي سيرفر على الإنترنت مسموح له يبعت إيميل باسم دومينك، "
                               "فأي حد يقدر يبعت رسائل مزوّرة تبان منك.",
                               "غيّر النهاية لـ -all (أو ~all في البداية).", rec[:200]))
        elif "-all" in rec:
            out.append(finding("dns", "good", "SPF مضبوط",
                               "السجل: %s" % rec[:200],
                               "بس السيرفرات المصرّح لها تبعت إيميل باسم دومينك.",
                               "سيب السجل زي ما هو.", rec[:200]))
        else:
            out.append(finding("dns", "low", "SPF ضعيف",
                               "السجل: %s" % rec[:200],
                               "النهاية مش -all، فالتزوير بيعدّي بسهولة أكبر.",
                               "اقفل السجل بـ -all.", rec[:200]))
    elif mx:
        out.append(finding("dns", "medium", "مفيش سجل SPF رغم وجود بريد",
                           "في سجلات MX بس مفيش TXT فيه v=spf1.",
                           "من غير SPF أي حد يقدر يبعت إيميل باسم دومينك، "
                           "والمستقبِل مش هيعرف يفرّق.",
                           "ضيف سجل TXT: v=spf1 include:<مزوّد البريد> -all", ""))
    dmarc_recs = [v for t, v in dns_query("_dmarc." + bare, "TXT") if v.lower().startswith("v=dmarc1")]
    details["DMARC"] = dmarc_recs
    if dmarc_recs:
        rec = dmarc_recs[0]
        m = re.search(r"p\s*=\s*(none|quarantine|reject)", rec.lower())
        policy = m.group(1) if m else "none"
        if policy == "none":
            out.append(finding("dns", "medium", "DMARC موجود بس من غير تنفيذ",
                               "السياسة p=none: %s" % rec[:200],
                               "p=none معناها بلّغني بس وما تعملش حاجة، فالرسائل المزوّرة "
                               "لسه بتوصل للضحية.",
                               "انقل لـ p=quarantine وبعدها p=reject بعد ما تراقب التقارير.",
                               rec[:200]))
        else:
            out.append(finding("dns", "good", "DMARC مفعّل",
                               "السياسة p=%s." % policy,
                               "الرسائل المزوّرة باسم دومينك بتترفض أو تتحجر.",
                               "سيبها، وفكّر في p=reject لو لسه مش كده.", rec[:200]))
    elif mx:
        out.append(finding("dns", "medium", "مفيش DMARC",
                           "مفيش TXT على _dmarc.%s." % bare,
                           "من غير DMARC مفيش سياسة تحدد مصير الرسائل المزوّرة باسمك.",
                           "ضيف TXT على _dmarc: v=DMARC1; p=quarantine; rua=mailto:dmarc@%s" % bare, ""))
    caa = [v for t, v in dns_query(bare, "CAA")]
    details["CAA"] = caa
    if not caa:
        out.append(finding("dns", "low", "مفيش سجلات CAA",
                           "مفيش CAA على الدومين.",
                           "من غير CAA أي جهة إصدار شهادات تقدر تطلع شهادة لدومينك.",
                           'ضيف CAA: 0 issue "letsencrypt.org"', ""))
    else:
        out.append(finding("dns", "good", "CAA محدد", "CAA: %s" % ", ".join(caa[:4]),
                           "بس الجهات المسموح لها تطلع شهادات لدومينك.",
                           "سيبها زي ما هي.", ", ".join(caa[:4])))
    return out, details


def fingerprint(resp):
    bits = []
    server = resp.header("server")
    if server:
        bits.append(server)
    for name in ("x-powered-by", "x-generator", "via", "x-aspnet-version"):
        val = resp.header(name)
        if val:
            bits.append("%s: %s" % (name, val))
    for ck in resp.header_all("set-cookie"):
        low = ck.lower()
        for needle, label in (("phpsessid", "PHP"), ("jsessionid", "Java"),
                              ("asp.net_sessionid", "ASP.NET"), ("laravel_session", "Laravel"),
                              ("connect.sid", "Node/Express"), ("csrftoken", "Django")):
            if needle in low and label not in bits:
                bits.append(label)
    body = resp.body[:200000].lower()
    for needle, label in ((b"wp-content", "WordPress"), (b"__next_data__", "Next.js"),
                          (b"django", "Django"), (b"react", "React"),
                          (b"cloudflare", "Cloudflare"), (b"shopify", "Shopify")):
        if needle in body and label not in bits:
            bits.append(label)
    seen = []
    for b in bits:
        if b not in seen:
            seen.append(b)
    return seen


# --------------------------------------------------------------------------
# تشغيل الفحص
# --------------------------------------------------------------------------

AREA_WEIGHT = {"headers": 30, "tls": 25, "paths": 20, "cookies": 10, "dns": 10, "https": 5}


def same_site(url, bare):
    try:
        host = urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return False
    return host == bare or host.endswith("." + bare)


def follow_redirects(resp, bare, max_hops=3):
    """يتابع التحويلات داخل نفس الدومين بس، عشان الفحص يقع على الصفحة الحقيقية."""
    chain = []
    hops = 0
    while resp.ok and resp.status in (301, 302, 303, 307, 308) and hops < max_hops:
        loc = resp.header("location") or ""
        if not loc:
            break
        nxt = urllib.parse.urljoin(resp.url, loc)
        if not same_site(nxt, bare):
            chain.append((resp.status, nxt, "خارج الدومين"))
            break
        chain.append((resp.status, nxt, ""))
        resp = http_get(nxt)
        time.sleep(DELAY)
        hops += 1
    return resp, chain


def run_scan(target, scan_paths=True):
    bare, host = clean_host(target)
    started = datetime.datetime.now()
    findings = []
    meta = {"target": target, "host": host, "bare": bare, "started": started,
            "ip": [], "fingerprint": [], "status": None, "error": "", "url": ""}

    https_resp = http_get("https://%s/" % host)
    time.sleep(DELAY)
    if not https_resp.ok and "شهادة TLS" in (https_resp.error or ""):
        # الشهادة هي المشكلة نفسها: نكمّل بقراءة بس من غير تحقّق، عشان نفحص الباقي ونقول السبب
        insecure = http_get("https://%s/" % host, ctx=make_context(verify=False))
        time.sleep(DELAY)
        if insecure.ok:
            meta["cert_invalid"] = https_resp.error
            https_resp = insecure
    https_resp, chain = follow_redirects(https_resp, bare)
    meta["chain"] = chain
    main_resp = https_resp
    if not https_resp.ok:
        http_resp = http_get("http://%s/" % host)
        time.sleep(DELAY)
        if http_resp.ok:
            main_resp = http_resp
            meta["url"] = http_resp.url
            findings.append(finding("https", "high", "الموقع مش شغال على HTTPS",
                                    "طلب HTTPS فشل: %s، بس HTTP رد %d." % (https_resp.error, http_resp.status),
                                    "كل اللي ماشي بين المستخدم والموقع مكشوف، وأي حد في الشبكة "
                                    "يقدر يقراه أو يعدّله.",
                                    "ركّب شهادة TLS (Let's Encrypt مجانية) وحوّل كل HTTP لـ HTTPS.",
                                    https_resp.error))
        else:
            meta["error"] = https_resp.error or http_resp.error or "الموقع مردّش"
            meta["unreachable"] = True
            findings.append(finding("https", "high", "الموقع مش بيرد",
                                    "HTTPS: %s، HTTP: %s." % (https_resp.error, http_resp.error),
                                    "مفيش فحص كامل من غير رد.", "اتأكد إن الدومين شغال ومظبوط.",
                                    meta["error"]))
            findings.extend(check_dns(bare, host)[0])
            return finish(meta, findings, None, None, started)

    meta["url"] = main_resp.url
    meta["status"] = main_resp.status
    meta["elapsed"] = main_resp.elapsed
    try:
        meta["ip"] = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except OSError:
        meta["ip"] = []

    findings.extend(check_headers(main_resp))
    findings.extend(check_cookies(main_resp))
    findings.extend(check_https_redirect(host, main_resp))
    meta["fingerprint"] = fingerprint(main_resp)

    probe = tls_probe(host) if main_resp.url.startswith("https") else {}
    tls_findings, cert = check_tls(host, probe, meta.get("cert_invalid", "")) if probe else ([], {})
    findings.extend(tls_findings)
    meta["cert"] = cert
    meta["tls_versions"] = probe.get("versions", {}) if probe else {}

    dns_findings, dns_details = check_dns(bare, host)
    findings.extend(dns_findings)
    meta["dns"] = dns_details

    if scan_paths:
        findings.extend(check_paths(main_resp.url, host, bare))
    return finish(meta, findings, main_resp, cert, started)


def finish(meta, findings, main_resp, cert, started):
    areas = {}
    for key in AREA_LABEL:
        group = [f for f in findings if f["area"] == key]
        areas[key] = {"score": area_score(group) if group else None,
                      "count": len(group)}
    total_weight = 0
    total = 0.0
    for key, weight in AREA_WEIGHT.items():
        if areas[key]["score"] is None:
            continue
        total += areas[key]["score"] * weight
        total_weight += weight
    overall = round(total / total_weight) if total_weight else 0
    if meta.get("unreachable"):
        overall = 0
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    meta["duration"] = round((datetime.datetime.now() - started).total_seconds(), 1)
    return {"meta": meta, "findings": findings, "areas": areas, "score": overall}


# --------------------------------------------------------------------------
# ملخص الطرفية
# --------------------------------------------------------------------------

def console_summary(result):
    meta = result["meta"]
    score = result["score"]
    grade, grade_ar = grade_from_score(score)
    findings = result["findings"]
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print("")
    print("  %s %s — فحص أمني عام" % (TOOL_NAME, TOOL_VERSION))
    print("  %s" % ("-" * 46))
    print("  الهدف:      %s" % meta["host"])
    print("  الحالة:     %s" % (meta["status"] or meta["error"] or "بدون رد"))
    if meta.get("unreachable"):
        print("  التقييم:    — (الموقع مردّش، مفيش تقييم)")
    else:
        print("  التقييم:    %d/100 (%s — %s)" % (score, grade, grade_ar))
    print("  المدة:      %s ثانية" % meta["duration"])
    print("  الوقت:      %s" % ar_date(meta["started"]))
    if meta.get("fingerprint"):
        print("  البصمة:     %s" % ", ".join(meta["fingerprint"][:5]))
    print("")
    for key, label in ([] if meta.get("unreachable") else AREA_LABEL.items()):
        a = result["areas"].get(key)
        if not a or a["score"] is None:
            continue
        g, gar = grade_from_score(a["score"])
        print("  %-18s %3d/100  %s" % (label, a["score"], g))
    print("")
    print("  النتائج: خطير %d | متوسط %d | منخفض %d | سليم %d" % (
        counts.get("high", 0), counts.get("medium", 0),
        counts.get("low", 0), counts.get("good", 0)))
    problems = [f for f in findings if f["severity"] in ("high", "medium")]
    if problems:
        print("")
        print("  أهم اللي محتاج تصليح:")
        for f in problems[:6]:
            print("   - [%s] %s" % (SEV_LABEL[f["severity"]], f["title"]))
    print("")
    return grade


# --------------------------------------------------------------------------
# التقرير العربي (HTML)
# --------------------------------------------------------------------------

REPORT_CSS = """
:root{
  --accent:#0f766e; --accent-soft:#e6f4f1; --accent-line:#cfe8e3;
  --ink:#182229; --muted:#66757f; --line:#e4e9ec; --bg:#f7f9fa; --card:#ffffff;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0; background:var(--bg); color:var(--ink);
  font-family:"Noto Kufi Arabic","DejaVu Sans",system-ui,sans-serif;
  font-size:15px; line-height:1.85; direction:rtl;
}
.wrap{max-width:900px; margin:0 auto; padding:32px 22px 56px}
.mono{font-family:"DejaVu Sans Mono",ui-monospace,monospace; unicode-bidi:plaintext;
  font-size:12.5px; color:var(--muted); word-break:break-word}
header.top{display:flex; align-items:flex-start; justify-content:space-between; gap:24px; flex-wrap:wrap}
.brand{font-size:13px; color:var(--muted); letter-spacing:.4px}
h1{margin:2px 0 4px; font-size:30px; line-height:1.3; font-weight:700; word-break:break-word}
.sub{color:var(--muted); font-size:13.5px}
.score{display:flex; align-items:center; gap:16px; margin-top:22px; padding:20px 22px;
  background:var(--card); border:1px solid var(--line); border-radius:16px}
.ring{position:relative; width:104px; height:104px; flex:0 0 auto}
.ring svg{transform:rotate(-90deg)}
.ring .val{position:absolute; inset:0; display:flex; flex-direction:column; align-items:center;
  justify-content:center; line-height:1.1}
.ring .val b{font-size:26px}
.ring .val span{font-size:11px; color:var(--muted)}
.score .txt h2{margin:0 0 4px; font-size:19px}
.score .txt p{margin:0; color:var(--muted); font-size:13.5px}
.areas{display:grid; grid-template-columns:repeat(auto-fit,minmax(132px,1fr)); gap:10px; margin:16px 0 30px}
.area{background:var(--card); border:1px solid var(--line); border-radius:12px; padding:12px 14px}
.area .n{font-size:12px; color:var(--muted)}
.area .g{font-size:22px; font-weight:700; line-height:1.2; margin-top:2px}
.area .g small{font-size:11.5px; font-weight:400; color:var(--muted); margin-inline-start:6px}
h3.sec{font-size:17px; margin:34px 0 12px; padding-bottom:8px; border-bottom:2px solid var(--accent-soft)}
h3.sec span{color:var(--muted); font-weight:400; font-size:13px; margin-inline-start:8px}
.f{background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px; margin-bottom:10px;
  break-inside:avoid; page-break-inside:avoid}
.f .hd{display:flex; align-items:flex-start; gap:10px; justify-content:space-between}
.f .t{font-weight:700; font-size:15.5px}
.chip{flex:0 0 auto; font-size:11.5px; padding:2px 10px; border-radius:999px; border:1px solid var(--line);
  color:var(--muted); background:#fbfcfc; white-space:nowrap}
.chip.high{background:var(--accent); color:#fff; border-color:var(--accent)}
.chip.medium{background:var(--accent-soft); color:var(--accent); border-color:var(--accent-line)}
.chip.good{background:var(--accent-soft); color:var(--accent); border-color:var(--accent-line)}
.row{display:grid; grid-template-columns:78px 1fr; gap:10px; margin-top:8px; font-size:14px}
.row .k{color:var(--muted); font-size:12.5px; padding-top:2px}
.row .v{min-width:0}
.ev{margin-top:10px; padding:8px 10px; background:var(--bg); border-radius:8px; border:1px solid var(--line);
  unicode-bidi:plaintext; text-align:start}
.kv{display:grid; grid-template-columns:150px 1fr; gap:6px 14px; font-size:13.5px;
  background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px 18px}
.kv .k{color:var(--muted)}
.kv .v{word-break:break-word}
footer{margin-top:38px; padding-top:18px; border-top:1px solid var(--line); color:var(--muted); font-size:12.5px}
footer ul{margin:8px 0 0; padding-inline-start:18px}
footer li{margin-bottom:4px}
.note{background:var(--accent-soft); border:1px solid var(--accent-line); border-radius:12px;
  padding:14px 16px; font-size:13.5px; margin-top:18px}
@media print{
  body{background:#fff; font-size:11.5pt}
  .wrap{max-width:none; padding:0}
  .score,.area,.f,.kv,.note{border-color:#ccc; box-shadow:none}
  h3.sec{page-break-after:avoid}
  a{color:inherit; text-decoration:none}
}
@media (max-width:560px){
  .row{grid-template-columns:1fr; gap:2px}
  .kv{grid-template-columns:1fr}
  h1{font-size:24px}
}
"""


def ring_svg(score, size=104):
    r = size / 2 - 8
    c = 2 * 3.141592653589793 * r
    filled = c * (score / 100.0)
    return ('<svg width="%d" height="%d" viewBox="0 0 %d %d">'
            '<circle cx="%d" cy="%d" r="%.1f" fill="none" stroke="#e4e9ec" stroke-width="9"/>'
            '<circle cx="%d" cy="%d" r="%.1f" fill="none" stroke="%s" stroke-width="9" '
            'stroke-linecap="round" stroke-dasharray="%.1f %.1f"/></svg>') % (
        size, size, size, size, size // 2, size // 2, r, size // 2, size // 2, r,
        ACCENT, filled, c)


def render_html(result):
    meta = result["meta"]
    score = result["score"]
    grade, grade_ar = grade_from_score(score)
    findings = result["findings"]
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    host = meta["host"]
    stamp = ar_date(meta["started"])

    parts = []
    parts.append('<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width,initial-scale=1">')
    parts.append('<title>تقرير فاحص — %s</title>' % e(host))
    parts.append('<style>%s</style></head><body><div class="wrap">' % REPORT_CSS)

    parts.append('<header class="top"><div>')
    parts.append('<div class="brand">%s · تقرير فحص أمني عام</div>' % e(TOOL_NAME))
    parts.append('<h1>%s</h1>' % e(host))
    parts.append('<div class="sub">%s · %s</div>' % (e(stamp), e(meta.get("url") or "")))
    parts.append('</div></header>')

    unreachable = bool(meta.get("unreachable"))
    if unreachable:
        parts.append('<div class="score"><div class="ring">%s<div class="val"><b>—</b></div></div>'
                     % ring_svg(0))
        parts.append('<div class="txt"><h2>تعذّر الفحص</h2>')
    else:
        parts.append('<div class="score"><div class="ring">%s<div class="val"><b>%d</b><span>من 100</span></div></div>'
                     % (ring_svg(score), score))
        parts.append('<div class="txt"><h2>التقييم العام: %s (%s)</h2>' % (e(grade), e(grade_ar)))
    summary_bits = []
    for sev in ("high", "medium", "low", "good"):
        if counts.get(sev):
            summary_bits.append("%s %d" % (SEV_LABEL[sev], counts[sev]))
    if unreachable:
        parts.append('<p>%s · الموقع مردّش على أي طلب، فالنتائج تحت من DNS بس</p>' % e(meta.get("error") or ""))
    else:
        parts.append('<p>%s · الفحص خلص في %s ثانية</p>' % (e(" · ".join(summary_bits) or "مفيش نتائج"), meta["duration"]))
    parts.append('</div></div>')

    parts.append('<div class="areas">')
    for key, label in ([] if unreachable else AREA_LABEL.items()):
        a = result["areas"].get(key)
        if not a or a["score"] is None:
            continue
        g, gar = grade_from_score(a["score"])
        parts.append('<div class="area"><div class="n">%s</div><div class="g">%s<small>%s</small></div></div>'
                     % (e(label), e(g), e(gar)))
    parts.append('</div>')

    for key, label in AREA_LABEL.items():
        group = [f for f in findings if f["area"] == key]
        if not group:
            continue
        group.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
        problems = len([f for f in group if f["severity"] in ("high", "medium", "low")])
        parts.append('<h3 class="sec">%s <span>%d ملاحظة، منها %d محتاجة تصليح</span></h3>'
                     % (e(label), len(group), problems))
        for f in group:
            title_html = e(f["title"])
            if f.get("ltr"):
                title_html += ' <span class="mono" dir="ltr" style="font-size:12.5px">%s</span>' % e(f["ltr"])
            parts.append('<div class="f"><div class="hd"><div class="t">%s</div>'
                         '<div class="chip %s">%s</div></div>' % (
                             title_html, e(f["severity"]), e(SEV_LABEL.get(f["severity"], f["severity"]))))
            parts.append('<div class="row"><div class="k">إيه ده</div><div class="v">%s</div></div>' % e(f["what"]))
            parts.append('<div class="row"><div class="k">ليه مهم</div><div class="v">%s</div></div>' % e(f["why"]))
            parts.append('<div class="row"><div class="k">إزاي تصلح</div><div class="v">%s</div></div>' % e(f["fix"]))
            if f.get("snippet"):
                parts.append('<div class="ev mono" dir="ltr">%s</div>' % e(f["snippet"]))
            if f.get("evidence"):
                ev_text = f["evidence"]
                if len(ev_text) > 240:
                    ev_text = ev_text[:240].rstrip() + " …"
                parts.append('<div class="ev mono">%s</div>' % e(ev_text))
            parts.append('</div>')

    # تفاصيل تقنية
    parts.append('<h3 class="sec">تفاصيل تقنية</h3><div class="kv">')
    rows = [("الحالة", str(meta.get("status") or meta.get("error") or "بدون رد")),
            ("العنوان", ", ".join(meta.get("ip") or []) or "—"),
            ("البصمة", ", ".join(meta.get("fingerprint") or []) or "مش واضحة"),
            ("زمن الرد", "%s ثانية" % meta.get("elapsed", "—"))]
    dns = meta.get("dns") or {}
    for key, label in (("A", "سجلات A"), ("AAAA", "سجلات AAAA"), ("NS", "سيرفرات الأسماء"),
                       ("MX", "سجلات MX"), ("TXT", "سجلات TXT"), ("DMARC", "DMARC"), ("CAA", "CAA")):
        vals = dns.get(key) or []
        if vals:
            rows.append((label, "، ".join(vals[:4])))
    cert = meta.get("cert") or {}
    if cert.get("issuer"):
        rows.append(("مُصدِر الشهادة", cert["issuer"]))
    if cert.get("subject"):
        rows.append(("اسم الشهادة", cert["subject"]))
    if cert.get("not_after"):
        rows.append(("انتهاء الشهادة", "%s (باقي %s يوم)" % (cert["not_after"].strftime("%Y-%m-%d"),
                                                           cert.get("days_left"))))
    vers = meta.get("tls_versions") or {}
    if vers:
        rows.append(("إصدارات TLS", "، ".join("%s: %s" % (k, "مدعوم" if v else "مقفول") for k, v in vers.items())))
    for k, v in rows:
        parts.append('<div class="k">%s</div><div class="v">%s</div>' % (e(k), e(v)))
    parts.append('</div>')

    parts.append('<div class="note">التقرير ده قراءة بس. الأداة بتطلب صفحات عامة وبتقرا اللي الموقع '
                 'بيردّ بيه، ومش بتجرّب أي استغلال ومش بتكسر أي حاجة. غياب ملاحظة مش دليل إن '
                 'الموقع آمن تمامًا، ووجود ملاحظة مش دليل على وجود ثغرة قابلة للاستغلال.</div>')

    parts.append('<footer><b>إيه اللي الأداة دي مش بتعمله</b><ul>')
    for line in [
        "مش بتخترق ومش بتحاول تدخل أي حساب، ومش بتجرّب SQL injection أو XSS أو أي استغلال.",
        "مش بتعمل تخمين مسارات (brute force) ولا فحص كلمات سر؛ بتشوف لستة قصيرة من المسارات المعروفة بس.",
        "مش بتفحص الموقع كله ولا بتزوّح روابط؛ بتفحص الصفحة الرئيسية بس.",
        "مش بتقرا JavaScript ولا بتشغّل الصفحة في متصفح، فمش بتشوف الحاجات اللي بتظهر بعد التحميل.",
        "مش بديل عن مراجعة كود أو اختبار اختراق. هي نقطة بداية سريعة وبتحكي إيه الناقص.",
    ]:
        parts.append('<li>%s</li>' % e(line))
    parts.append('</ul><div style="margin-top:12px">%s %s · %s</div></footer>' % (e(TOOL_NAME), e(TOOL_VERSION), e(stamp)))
    parts.append('</div></body></html>')
    return "\n".join(parts)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="fahis.py",
        description="فاحص — فحص أمني عام لأي دومين، بتقرير عربي. بايثون قياسي فقط.")
    ap.add_argument("target", help="الدومين أو اللينك، مثال: example.com")
    ap.add_argument("--out", "-o", help="مسار التقرير HTML (اختياري)")
    ap.add_argument("--no-paths", action="store_true", help="تخطي فحص المسارات المعروفة")
    ap.add_argument("--open", action="store_true", help="يفتح التقرير في المتصفح بعد الفحص")
    args = ap.parse_args(argv)

    try:
        result = run_scan(args.target, scan_paths=not args.no_paths)
    except KeyboardInterrupt:
        print("\nاتوقفت.")
        return 130
    grade = console_summary(result)

    host = result["meta"]["host"]
    out = args.out or "%s-%s-%s.html" % (TOOL_SLUG, host.replace(":", "_"),
                                         result["meta"]["started"].strftime("%Y%m%d-%H%M"))
    try:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(render_html(result))
        print("  التقرير: %s" % os.path.abspath(out))
    except OSError as exc:
        print("  مش قادر أكتب التقرير: %s" % exc)
        return 1
    print("")
    if args.open:
        try:
            import webbrowser
            webbrowser.open("file://" + os.path.abspath(out))
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
