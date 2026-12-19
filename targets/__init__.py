# -*- coding: utf-8 -*-
"""أنواع الأهداف في فينرير — كل فاحص بيرجّع نتايج بنفس شكل باقي التطبيق.

    from targets import run
    findings = run("apk", {"path": "/tmp/app.apk"})

الأنواع: server / apk / api / secrets / domain.
كل واحد بيشتغل فعلاً: مفيش نتايج ثابتة ولا محاكاة.
"""
import base64
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

UA = "Fenrir/1.1 (authorized owner scan)"
TIMEOUT = 15


def F(key, sev, title, what, why, fix, tool, evidence=""):
    return {"key": key, "severity": sev, "title": title, "what": what,
            "why": why, "fix": fix, "tool": tool, "evidence": str(evidence)[:600]}


def _tool(name, env, extra=()):
    p = os.environ.get(env)
    if p and os.path.exists(p):
        return p
    p = shutil.which(name)
    if p:
        return p
    for c in list(extra):
        c = os.path.expanduser(c)
        if os.path.exists(c):
            return c
    return None


def _http(url, method="GET", headers=None, data=None, timeout=TIMEOUT, allow_redirects=True):
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("User-Agent", UA)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPHandler(),
                                         urllib.request.HTTPSHandler(context=ctx))
    started = time.time()
    try:
        r = opener.open(req, timeout=timeout)
        body = r.read(400000)
        return {"ok": True, "status": r.status, "headers": dict(r.headers.items()),
                "body": body, "url": r.geturl(), "ms": int((time.time() - started) * 1000)}
    except urllib.error.HTTPError as e:
        return {"ok": True, "status": e.code, "headers": dict(e.headers.items()),
                "body": b"", "url": url, "ms": int((time.time() - started) * 1000)}
    except Exception as e:
        return {"ok": False, "status": 0, "headers": {}, "body": b"", "url": url,
                "error": str(e), "ms": int((time.time() - started) * 1000)}


# ======================================================================
# 1) سيرفر / IP — nmap -sV ثم مطابقة CVE من NVD
# ======================================================================
def scan_server(spec, emit=None):
    host = (spec.get("host") or "").strip()
    ports = spec.get("ports") or "1-1000"
    if not host:
        return [F("server.nohost", "high", "مفيش هدف", "لازم IP أو دومين.",
                  "من غير هدف مفيش فحص.", "اكتب IP أو دومين.", "server")]
    nmap = _tool("nmap", "NMAP_BIN", ["~/fenrir-tools/nmap", "~/mirsad-tools/nmap",
                                      "/usr/bin/nmap", "/usr/local/bin/nmap"])
    if not nmap:
        return [F("server.nonmap", "medium", "nmap مش متثبت",
                  "مش لاقي nmap على الجهاز.", "من غيره مفيش فحص منافذ أو إصدارات.",
                  "ثبّت nmap: apt install nmap", "server")]
    datadir = os.environ.get("NMAP_DATADIR") or os.path.join(
        os.path.dirname(os.path.abspath(nmap)), "share", "nmap")
    if not os.path.isdir(datadir):
        datadir = "/usr/share/nmap"
    xml_path = tempfile.mktemp(suffix=".xml")
    cmd = [nmap, "-sT", "-sV", "-Pn", "--version-light", "-v", "--datadir", datadir,
           "-p", str(ports), "--max-rate", "400", "--host-timeout", "300s",
           "-oX", xml_path, host]
    if emit:
        emit("server", "$ nmap -sT -sV -p %s %s" % (ports, host))
    ver_note = ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
        if emit:
            for line in (proc.stdout or "").splitlines()[-40:]:
                emit("server", line)
        combined = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0 or "nse_main.lua" in combined or "QUITTING" in combined:
            # مكتبة NSE ناقصة: بنكمّل بفحص منافذ عادي بدل ما الفحص كله يفشل
            if emit:
                emit("server", "كشف الإصدارات مش متاح على nmap ده — بكمّل بفحص المنافذ")
            ver_note = ("nmap على الجهاز ده مش قادر يقرا إصدارات الخدمات "
                        "(مكتبة NSE ناقصة)، فالفحص ده للمنافذ بس. ثبّت nmap من apt "
                        "عشان تحصل على الإصدارات ومطابقة CVE.")
            cmd2 = [c for c in cmd if c not in ("-sV", "--version-light")]
            proc = subprocess.run(cmd2, capture_output=True, text=True, timeout=420)
            if emit:
                for line in (proc.stdout or "").splitlines()[-20:]:
                    emit("server", line)
    except Exception as e:
        return [F("server.nmaperr", "medium", "فحص المنافذ فشل",
                  "nmap مردّش: %s" % e, "من غير نتيجة مفيش تحليل.",
                  "اتأكد إن nmap شغال وإن الهدف بيسمع.", "server")]

    import xml.etree.ElementTree as ET
    findings = []
    services = []
    try:
        tree = ET.parse(xml_path)
    except Exception:
        return [F("server.noxml", "medium", "مفيش نتيجة من nmap",
                  "الملف اللي رجع من nmap مش مقروء.", "معناها الفحص مكملش.",
                  "جرّب تاني أو قلّل عدد البورتات.", "server")]
    finally:
        try:
            os.unlink(xml_path)
        except OSError:
            pass

    for port in tree.iter("port"):
        st = port.find("state")
        if st is None or st.get("state") != "open":
            continue
        num = int(port.get("portid"))
        svc = port.find("service") or None
        name = svc.get("name") if svc is not None else "?"
        product = (svc.get("product") or "") if svc is not None else ""
        version = (svc.get("version") or "") if svc is not None else ""
        services.append((num, name, product, version))
        findings.append(_port_finding(num, name, product, version))

    if ver_note:
        findings.append(F("server.nover", "info", "كشف الإصدارات مش متاح", ver_note,
                          "من غير الإصدارات مفيش مطابقة CVE دقيقة.",
                          "ثبّت nmap من مدير الحزم بدل النسخة الاستاتيكية.", "nmap"))
    if emit:
        emit("server", "%d خدمة مفتوحة — بندوّر على CVE" % len(services))
    for num, name, product, version in services:
        if not product:
            continue
        for cve in lookup_cves(product, version):
            findings.append(_cve_finding(num, product, version, cve))
    return findings


BAD_PORTS = {
    21: ("critical", "FTP مفتوح"), 23: ("critical", "Telnet مفتوح"),
    445: ("critical", "SMB مكشوف"), 1433: ("critical", "SQL Server مكشوف"),
    3306: ("critical", "MySQL مكشوف"), 5432: ("critical", "PostgreSQL مكشوف"),
    6379: ("critical", "Redis مكشوف"), 27017: ("critical", "MongoDB مكشوف"),
    9200: ("critical", "Elasticsearch مكشوف"), 2375: ("critical", "Docker API مكشوف"),
    3389: ("high", "RDP مكشوف"), 5900: ("high", "VNC مكشوف"),
    11211: ("high", "Memcached مكشوف"), 22: ("medium", "SSH مكشوف على الإنترنت"),
    25: ("medium", "SMTP مكشوف"),
}


NORMAL_PORTS = {80: "HTTP", 443: "HTTPS"}


def _port_finding(num, name, product, version):
    if num in NORMAL_PORTS:
        return F("server.port.%d" % num, "good", "%s شغال — %d" % (NORMAL_PORTS[num], num),
                 "البورت %d مفتوح وده متوقع لموقع ويب." % num,
                 "المهم إن الإعداد جواه سليم، مش إنه مفتوح.",
                 "راجع الشهادة والهيدرات على البورت ده.", "nmap",
                 "%d/tcp open · %s" % (num, name))
    sev, title = BAD_PORTS.get(num, ("low", "بورت مفتوح"))
    ev = "%d/tcp · %s" % (num, name)
    if product:
        ev += " · %s %s" % (product, version)
    what = "خدمة %s شغالة على البورت %d ومتاحة من الإنترنت." % (name, num)
    if num in BAD_PORTS:
        why = "الخدمة دي من النوع اللي مش المفروض يبقى ظاهر على الإنترنت، وبتتستهدف آليًا كل يوم."
        fix = "اقفل البورت من الفايروول، أو اقصره على عناوين معروفة."
    else:
        why = "كل خدمة مفتوحة بتزوّد مساحة الهجوم، وخصوصًا لو نسختها قديمة."
        fix = "اتأكد إن الخدمة محتاجة تبقى مفتوحة، وحدّثها لآخر نسخة."
    return F("server.port.%d" % num, sev, "%s — %d" % (title, num), what, why, fix, "nmap", ev)


def lookup_cves(product, version, limit=4):
    """CVE من NVD (مجاني، من غير مفتاح). بيرجع [] لو الخدمة مش معروفة."""
    q = ("%s %s" % (product, version)).strip()
    if len(q) < 3:
        return []
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s"
           "&resultsPerPage=%d" % (urllib.parse.quote(q), limit))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read().decode("utf-8"))
    except Exception:
        return _circl_cves(product, version, limit)
    out = []
    for v in data.get("vulnerabilities", [])[:limit]:
        c = v.get("cve", {})
        desc = ""
        for d in c.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        metrics = c.get("metrics", {})
        score = 0.0
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(k):
                try:
                    score = float(metrics[k][0]["cvssData"]["baseScore"])
                except Exception:
                    pass
                break
        out.append({"id": c.get("id", "?"), "desc": desc[:300], "score": score})
    return out


def _circl_cves(product, version, limit=4):
    try:
        url = "https://cve.circl.lu/api/search/%s/%s" % (
            urllib.parse.quote(product.lower()), urllib.parse.quote(version))
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8"))
    except Exception:
        return []
    out = []
    items = data.get("results", data) if isinstance(data, dict) else data
    for it in (items or [])[:limit]:
        if not isinstance(it, dict):
            continue
        out.append({"id": it.get("id", "?"), "desc": (it.get("summary") or "")[:300],
                    "score": float(it.get("cvss") or 0)})
    return out


def _cve_finding(num, product, version, cve):
    sev = "critical" if cve["score"] >= 9 else "high" if cve["score"] >= 7 else "medium"
    return F("server.cve.%s" % cve["id"], sev,
             "%s على %s %s" % (cve["id"], product, version),
             "النسخة اللي شغالة على البورت %d (%s %s) ليها ثغرة منشورة: %s" % (
                 num, product, version, cve["desc"][:220] or cve["id"]),
             "الثغرة دي متسجلة ومتقيّمة %.1f، والكود اللي بيستغلها بيبقى متاح للعامة." % cve["score"],
             "حدّث %s لآخر نسخة، ولو مش متاح اتبع الحماية المؤقتة اللي ناشرها المورّد." % product,
             "nvd", "%s · %s %s · CVSS %.1f" % (cve["id"], product, version, cve["score"]))


# ======================================================================
# 2) APK — المانيفست الثنائي + أسرار مكتوبة جوه الحزمة
# ======================================================================
SECRET_PATTERNS = [
    ("google_api", r"AIza[0-9A-Za-z_\-]{35}", "مفتاح Google API"),
    ("aws_key", r"AKIA[0-9A-Z]{16}", "مفتاح AWS"),
    ("aws_secret", r"(?i)aws.{0,20}(secret|private).{0,20}['\"]([A-Za-z0-9/+=]{40})['\"]", "سر AWS"),
    ("stripe", r"sk_live_[0-9A-Za-z]{20,}", "مفتاح Stripe حقيقي"),
    ("firebase", r"https://[a-z0-9\-]+\.firebaseio\.com", "رابط Firebase"),
    ("private_key", r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----", "مفتاح خاص"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", "توكن JWT"),
    ("slack", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "توكن Slack"),
    ("github", r"gh[pousr]_[A-Za-z0-9]{36,}", "توكن GitHub"),
    ("password", r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,}['\"]", "كلمة سر مكتوبة"),
]

DANGEROUS_PERMS = {
    "android.permission.READ_SMS": ("critical", "قراءة الرسائل القصيرة"),
    "android.permission.RECEIVE_SMS": ("high", "استقبال الرسائل القصيرة"),
    "android.permission.SEND_SMS": ("high", "إرسال رسائل قصيرة"),
    "android.permission.CALL_PHONE": ("medium", "إجراء مكالمات"),
    "android.permission.READ_CONTACTS": ("high", "قراءة جهات الاتصال"),
    "android.permission.WRITE_CONTACTS": ("medium", "تعديل جهات الاتصال"),
    "android.permission.READ_CALL_LOG": ("high", "قراءة سجل المكالمات"),
    "android.permission.RECORD_AUDIO": ("high", "تسجيل الصوت"),
    "android.permission.CAMERA": ("medium", "الكاميرا"),
    "android.permission.ACCESS_FINE_LOCATION": ("high", "الموقع الدقيق"),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("critical", "الموقع في الخلفية"),
    "android.permission.READ_EXTERNAL_STORAGE": ("low", "قراءة التخزين"),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("medium", "الكتابة على التخزين"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("critical", "تثبيت تطبيقات تانية"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "الرسم فوق التطبيقات"),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", "قراءة كل التطبيقات المثبتة"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("critical", "خدمة إمكانية الوصول"),
    "android.permission.READ_PHONE_STATE": ("medium", "بيانات الجهاز والخط"),
}


def _axml_strings(data):
    """بيقرا جدول السلاسل من AndroidManifest.xml الثنائي (AXML)."""
    if len(data) < 8:
        return []
    off = 8
    while off + 8 <= len(data):
        ctype = int.from_bytes(data[off:off + 2], "little")
        size = int.from_bytes(data[off + 4:off + 8], "little")
        if size <= 0 or off + size > len(data):
            break
        if ctype == 0x0001:
            return _read_pool(data, off)
        off += size
    return []


def _read_pool(data, off):
    try:
        count = int.from_bytes(data[off + 8:off + 12], "little")
        flags = int.from_bytes(data[off + 16:off + 20], "little")
        strings_start = int.from_bytes(data[off + 20:off + 24], "little")
        utf8 = bool(flags & 0x100)
        base = off + strings_start
        out = []
        for i in range(min(count, 4000)):
            o = int.from_bytes(data[off + 28 + i * 4:off + 32 + i * 4], "little")
            q = base + o
            if utf8:
                n1 = data[q]; q += 1
                if n1 & 0x80:
                    q += 1
                n2 = data[q]; q += 1
                if n2 & 0x80:
                    n2 = ((n2 & 0x7f) << 8) | data[q]; q += 1
                out.append(data[q:q + n2].decode("utf-8", "ignore"))
            else:
                n = int.from_bytes(data[q:q + 2], "little"); q += 2
                if n & 0x8000:
                    n = ((n & 0x7fff) << 16) | int.from_bytes(data[q:q + 2], "little"); q += 2
                out.append(data[q:q + n * 2].decode("utf-16-le", "ignore"))
        return out
    except Exception:
        return []


def scan_apk(spec, emit=None):
    path = spec.get("path") or ""
    if not os.path.exists(path):
        return [F("apk.nofile", "high", "الملف مش موجود", "مفيش APK على المسار ده.",
                  "من غير الملف مفيش فحص.", "ارفع ملف APK صالح.", "apk", path)]
    if not zipfile.is_zipfile(path):
        return [F("apk.notzip", "high", "الملف مش APK صالح",
                  "الملف مش حزمة ZIP سليمة، وكل APK لازم يكون ZIP.",
                  "ممكن يكون الملف تلف أو مش تطبيق أندرويد.", "ارفع APK صالح.", "apk", path)]
    findings = []
    try:
        z = zipfile.ZipFile(path)
    except Exception as e:
        return [F("apk.badzip", "high", "مش قادر أفتح الحزمة", str(e),
                  "الملف متضرر.", "جرّب ترفعه تاني.", "apk")]
    names = z.namelist()
    size_mb = os.path.getsize(path) / 1048576.0
    if emit:
        emit("apk", "الحزمة: %d ملف · %.1f ميجا" % (len(names), size_mb))

    manifest = b""
    if "AndroidManifest.xml" in names:
        manifest = z.read("AndroidManifest.xml")
    strings = _axml_strings(manifest)
    joined = "\n".join(strings)

    pkg = ""
    for cand in strings:
        if re.match(r"^[a-z][a-z0-9_]+(\.[a-z0-9_]+){2,}$", cand) and not cand.startswith(
                ("android.", "com.android.", "androidx.", "java.", "kotlin.")):
            pkg = cand
            break
    ver = ""
    if "versionName" in strings:
        i = strings.index("versionName")
        for cand in strings[i + 1:i + 16]:
            if re.match(r"^\d+(\.\d+){1,3}$", cand):
                ver = cand
                break
    if emit:
        emit("apk", "الحزمة: %s · الإصدار: %s" % (pkg or "؟", ver or "؟"))

    # الأذونات
    perms = sorted({p for p in DANGEROUS_PERMS if p in joined})
    if emit:
        emit("apk", "%d إذن خطير من %d" % (len(perms), len(DANGEROUS_PERMS)))
    for p in perms:
        sev, label = DANGEROUS_PERMS[p]
        findings.append(F("apk.perm." + p.split(".")[-1].lower(), sev,
                          "إذن خطير: %s" % label,
                          "التطبيق بيطلب %s." % p,
                          "الأذونات دي بتوصل لبيانات المستخدم أو بتخلي التطبيق يتحكم في الجهاز، "
                          "ولو التطبيق اتخترق أو مش موثوق، دي أوسع باب فيه.",
                          "شيل الإذن لو مش مستخدم فعلاً، واطلبه وقت الحاجة بس (runtime permission).",
                          "apk", p))

    # سياسة الشبكة
    has_nsc = any("network_security_config" in x for x in strings)
    if not has_nsc:
        findings.append(F("apk.nonstc", "medium", "مفيش سياسة شبكة محددة",
                          "التطبيق مش معرّف networkSecurityConfig في المانيفست.",
                          "من غيرها السلوك الافتراضي بيختلف بين إصدارات أندرويد، "
                          "ومش مضمون إن HTTP يبقى ممنوع.",
                          "ضيف res/xml/network_security_config.xml فيه cleartextTrafficPermitted=false "
                          "واربطه في المانيفست.",
                          "apk", "networkSecurityConfig مش موجود"))

    # الأسرار والروابط
    scanned = 0
    seen = set()
    for n in names:
        if n.endswith("/") or n.startswith("META-INF/"):
            continue
        if not n.endswith((".dex", ".xml", ".json", ".properties", ".txt", ".js", ".so", ".bin")):
            continue
        try:
            if z.getinfo(n).file_size > 12 * 1048576:
                continue
            blob = z.read(n)
        except Exception:
            continue
        scanned += 1
        try:
            text = blob.decode("utf-8", "ignore")
        except Exception:
            continue
        for key, pat, label in SECRET_PATTERNS:
            for mm in re.finditer(pat, text):
                hit = mm.group(0)[:120]
                sig = (key, hit[:40])
                if sig in seen:
                    continue
                seen.add(sig)
                sev = "critical" if key in ("private_key", "aws_secret", "stripe", "password") else "high"
                findings.append(F("apk.secret.%s.%d" % (key, len(seen)), sev,
                                  "%s جوه الحزمة" % label,
                                  "لقينا %s مكتوب صريح في %s." % (label, n),
                                  "أي حد يحمّل الـ APK ويقراه بيلاقي المفتاح ده، ويقدر يستخدمه "
                                  "باسمك أو يدخل على بياناتك.",
                                  "شيل المفتاح من الكود، بدّله على السيرفر، واعمل مفتاح جديد "
                                  "لأن القديم لازم يتحسب مسرّب.",
                                  "apk", "%s: %s" % (n, hit)))
    if emit:
        emit("apk", "اتفحص %d ملف جوه الحزمة · %d نتيجة" % (scanned, len(findings)))

    # روابط HTTP
    IGNORE = ("schemas.android.com", "www.w3.org", "ns.adobe.com", "apache.org",
              "purl.org", "xml.org", "android.com/apk", "google.com/apk")
    urls = set()
    for _u in re.findall(r"http://[A-Za-z0-9\.\-]+(?::\d+)?[^\s\"\'<>]{0,40}", joined):
        if not any(h in _u for h in IGNORE):
            urls.add(_u)
    for u in list(urls)[:5]:
        findings.append(F("apk.http." + str(abs(hash(u)) % 9999), "medium",
                          "رابط HTTP عادي في التطبيق",
                          "التطبيق فيه رابط %s." % u,
                          "الروابط دي بتتبعت من غير تشفير، وأي حد على الشبكة يقدر يقراها أو يعدّلها.",
                          "غيّر الرابط لـ HTTPS، ولو السيرفر مش بيدعمه ركّب شهادة.",
                          "apk", u))
    z.close()
    return findings


# ======================================================================
# 3) API — المصادقة، الوصول لبيانات مستخدم تاني، وحد المعدّل
# ======================================================================
def scan_api(spec, emit=None):
    base = (spec.get("base") or "").strip().rstrip("/")
    if not base.startswith("http"):
        return [F("api.nobase", "high", "مفيش عنوان API",
                  "لازم عنوان كامل زي https://api.example.com",
                  "من غيره مفيش فحص.", "اكتب عنوان الـ API.", "api")]
    findings = []
    endpoints = spec.get("endpoints") or []
    token_a = spec.get("token_a") or ""
    token_b = spec.get("token_b") or ""
    probe = endpoints[0] if endpoints else "/"
    url = base + probe

    if emit:
        emit("api", "GET %s (بدون توكن)" % url)
    r = _http(url)
    if not r["ok"]:
        return [F("api.unreach", "medium", "الـ API مش بيرد",
                  "الطلب فشل: %s" % r.get("error"), "من غير رد مفيش فحص.",
                  "اتأكد من العنوان والإنترنت.", "api", url)]
    if r["status"] < 400 and r["body"]:
        findings.append(F("api.noauth", "critical", "نقطة نهاية مفتوحة بدون تسجيل دخول",
                          "%s بترد %s من غير أي توكن." % (url, r["status"]),
                          "أي حد على الإنترنت بيقدر يقرا الداتا دي من غير حساب.",
                          "فعّل مصادقة على المسار ده، وارجع 401 لأي طلب من غير توكن.",
                          "api", "GET %s → %s · %d بايت" % (url, r["status"], len(r["body"]))))
    else:
        if emit:
            emit("api", "من غير توكن: %s ✓" % r["status"])

    # BOLA / IDOR: نجرب توكن مستخدم على كائن مستخدم تاني
    if token_a:
        h = {"Authorization": "Bearer " + token_a}
        if emit:
            emit("api", "بتوكن المستخدم أ: GET %s" % url)
        ra = _http(url, headers=h)
        if ra["status"] < 400:
            ids = set(re.findall(r'"id"\s*:\s*"?(\d+)"?', (ra["body"] or b"").decode("utf-8", "ignore")))
            swapped = 0
            for i in list(ids)[:3]:
                other = str(int(i) + 1)
                u2 = re.sub(r"/%s(\b|/)" % re.escape(i), "/%s\\1" % other, url, count=1)
                if u2 == url:
                    continue
                r2 = _http(u2, headers=h)
                swapped += 1
                if r2["status"] == 200 and r2["body"] and r2["body"] != ra["body"]:
                    findings.append(F("api.bola.%d" % swapped, "critical",
                                      "بيانات مستخدم تاني متاحة بتوكنك",
                                      "توكن المستخدم أ رجّع %s بكائن المستخدم %s." % (r2["status"], other),
                                      "ده IDOR/BOLA: أي مستخدم مسجل يقدر يقرا بيانات غيره بمجرد "
                                      "تغيير الرقم في العنوان.",
                                      "اتأكد في السيرفر إن الكائن بتاع نفس المستخدم صاحب التوكن، "
                                      "ومتعتمدش على الرقم اللي جاي من العميل.",
                                      "api", "GET %s بتوكن أ → %s" % (u2, r2["status"])))
                    break
            if emit:
                emit("api", "جرّبنا %d كائن بمستخدم تاني" % swapped)
        else:
            if emit:
                emit("api", "توكن أ مرفوض (%s)" % ra["status"])

    # حد المعدّل: 15 طلب ورا بعض
    codes = []
    started = time.time()
    for _ in range(15):
        rr = _http(url, headers=({"Authorization": "Bearer " + token_a} if token_a else {}),
                   timeout=8)
        codes.append(rr["status"])
    span = max(0.001, time.time() - started)
    limited = [c for c in codes if c == 429]
    if emit:
        emit("api", "15 طلب في %.1f ثانية · 429: %d" % (span, len(limited)))
    if not limited and all(c < 500 for c in codes):
        findings.append(F("api.ratelimit", "high", "مفيش حد لعدد الطلبات",
                          "١٥ طلب ورا بعض في %.1f ثانية، ومفيش ولا رد 429." % span,
                          "من غير حد، أي حد يقدر يجرّب ملايين الاحتمالات (تخمين باسورد، "
                          "تعداد بيانات) من غير ما يتوقف.",
                          "حط حد لكل IP ولكل حساب، وارجع 429 مع Retry-After.",
                          "api", "15 طلب · أكواد: %s" % ",".join(str(c) for c in codes[:15])))

    # الهيدرات الأمنية على الـ API
    for name, key, sev, why in (
        ("strict-transport-security", "api.hsts", "high", "الاتصال ممكن ينزل لـ HTTP."),
        ("x-content-type-options", "api.xcto", "low", "المتصفح ممكن يخمّن نوع الرد."),
    ):
        if not any(k.lower() == name for k in r["headers"]):
            findings.append(F(key, sev, "هيدر %s ناقص" % name,
                              "الرد من الـ API مش فيه %s." % name,
                              why, "ضيف الهيدر على كل ردود الـ API.", "api", name))
    return findings


# ======================================================================
# 4) تسريب أسرار — ريبو أو أرشيف
# ======================================================================
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf",
            ".eot", ".mp4", ".mp3", ".zip", ".gz", ".apk", ".pdf", ".so", ".dll", ".pyc"}


def scan_secrets(spec, emit=None):
    path = spec.get("path") or ""
    repo = spec.get("repo") or ""
    tmp = None
    if repo and not path:
        git = _tool("git", "GIT_BIN", ["/usr/bin/git"])
        if not git:
            return [F("secrets.nogit", "medium", "git مش متثبت", "مش لاقي git.",
                      "من غيره مفيش سحب للريبو.", "ثبّت git.", "secrets")]
        tmp = tempfile.mkdtemp(prefix="fenrir-repo-")
        if emit:
            emit("secrets", "git clone --depth 1 %s" % repo)
        try:
            subprocess.run([git, "clone", "--depth", "1", repo, tmp], capture_output=True,
                           text=True, timeout=300, check=True)
        except Exception as e:
            return [F("secrets.clone", "medium", "مش قادر أسحب الريبو",
                      "git clone فشل: %s" % str(e)[:200],
                      "لو الريبو خاص لازم توكن، ولو مش موجود مفيش فحص.",
                      "اتأكد من الرابط أو ارفع الأرشيف بدلًا منه.", "secrets", repo)]
        path = tmp
    if not path or not os.path.exists(path):
        return [F("secrets.nopath", "high", "مفيش مصدر",
                  "لازم ريبو أو أرشيف أو مجلد.",
                  "من غير مصدر مفيش فحص.", "ارفع أرشيف أو حط رابط ريبو.", "secrets")]

    findings = []
    files = 0
    skipped = 0
    for root, dirs, names in os.walk(path):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", "dist", "build")]
        for n in names:
            ext = os.path.splitext(n)[1].lower()
            if ext in SKIP_EXT:
                skipped += 1
                continue
            fp = os.path.join(root, n)
            try:
                if os.path.getsize(fp) > 2 * 1048576:
                    skipped += 1
                    continue
                text = open(fp, "rb").read().decode("utf-8", "ignore")
            except Exception:
                continue
            files += 1
            rel = os.path.relpath(fp, path)
            if n in (".env", ".env.local", "id_rsa", "id_dsa", ".npmrc", ".pypirc"):
                findings.append(F("secrets.file." + n.replace(".", ""), "critical",
                                  "ملف أسرار متسرب: %s" % n,
                                  "الملف %s موجود في المشروع." % rel,
                                  "الملفات دي بتحتوي مفاتيح وكلمات سر جاهزة للاستخدام.",
                                  "شيل الملف من الريبو، ضيفه لـ .gitignore، وبدّل كل اللي جواه.",
                                  "secrets", rel))
            for key, pat, label in SECRET_PATTERNS:
                for mm in re.finditer(pat, text):
                    hit = mm.group(0)[:100]
                    line = text[:mm.start()].count("\n") + 1
                    sev = "critical" if key in ("private_key", "aws_secret", "stripe", "password") else "high"
                    findings.append(F("secrets.%s.%s.%d" % (key, rel.replace("/", "_")[:40], line),
                                      sev, "%s في %s" % (label, rel),
                                      "لقينا %s مكتوب في %s سطر %d." % (label, rel, line),
                                      "أي حد عنده وصول للريبو (أو نسخة منه) بيقدر يستخدم المفتاح ده.",
                                      "شيل السر من الكود، حطه في متغيرات بيئة، وبدّل المفتاح فورًا.",
                                      "secrets", "%s:%d · %s" % (rel, line, hit)))
    if emit:
        emit("secrets", "اتفحص %d ملف (تخطّينا %d)" % (files, skipped))
    if files and not findings:
        findings.append(F("secrets.clean", "good", "مفيش أسرار ظاهرة",
                          "اتفحص %d ملف ومفيش مفاتيح أو كلمات سر مكتوبة." % files,
                          "ده مش ضمان كامل — الفحص بيدوّر على أنماط معروفة بس.",
                          "استمر على نفس القاعدة: الأسرار في متغيرات بيئة.", "secrets"))
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    return findings


# ======================================================================
# 5) بريد ونطاق — SPF, DKIM, DMARC, نطاقات فرعية منسية, بورتات
# ======================================================================
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "s1", "mail",
                  "dkim", "smtp", "mandrill", "sendgrid"]


def _dns_txt(name):
    dig = _tool("dig", "DIG_BIN", ["/usr/bin/dig"])
    if not dig:
        return []
    try:
        out = subprocess.run([dig, "+short", "+time=5", "+tries=1", "TXT", name],
                             capture_output=True, text=True, timeout=15)
        return [l.strip().strip('"') for l in out.stdout.splitlines() if l.strip()]
    except Exception:
        return []


def scan_domain_mail(spec, emit=None):
    host = (spec.get("host") or "").strip().lower()
    if not host:
        return [F("mail.nohost", "high", "مفيش نطاق", "لازم اسم النطاق.",
                  "من غيره مفيش فحص.", "اكتب النطاق.", "domain")]
    findings = []
    txt = _dns_txt(host)
    spf = [r for r in txt if r.lower().startswith("v=spf1")]
    if emit:
        emit("domain", "SPF: %s" % (spf[0][:100] if spf else "مفيش"))
    if not spf:
        findings.append(F("mail.spf", "high", "مافيش SPF",
                          "مفيش سجل TXT بيحدد السيرفرات المسموح لها تبعت بريد باسم النطاق.",
                          "أي حد يقدر يبعت إيميلات باسم نطاقك، وهتوصل للإنبوكس.",
                          "ضيف TXT: v=spf1 include:_spf.<مزوّدك> -all", "dig"))
    else:
        rec = spf[0].lower()
        if "+all" in rec:
            findings.append(F("mail.spfall", "critical", "SPF مفتوح (+all)",
                              "السجل بيقول أي سيرفر في الدنيا مسموح له يبعت باسمك.",
                              "ده أسوأ إعداد ممكن — تزوير كامل للإيميل باسم النطاق.",
                              "امسح +all وحط -all مع السيرفرات المسموحة.", "dig", rec[:200]))
        elif "~all" in rec:
            findings.append(F("mail.spfsoft", "low", "SPF ضعيف (~all)",
                              "التزوير بياخد علامة «مش موثوق» بس، ومش بيترفض.",
                              "إيميلات مزوّرة بتوصل للإنبوكس.",
                              "غيّرها لـ -all بعد ما تراجع السيرفرات.", "dig", rec[:200]))

    dmarc = [r for r in _dns_txt("_dmarc." + host) if "v=dmarc1" in r.lower()]
    if emit:
        emit("domain", "DMARC: %s" % (dmarc[0][:100] if dmarc else "مفيش"))
    if not dmarc:
        findings.append(F("mail.dmarc", "high", "مافيش DMARC",
                          "مفيش سجل _dmarc، فمفيش سياسة للبريد المزوّر.",
                          "SPF لوحده مش كفاية؛ DMARC هو اللي بيقول للمزوّد يرفض التزوير.",
                          "ضيف TXT على _dmarc: v=DMARC1; p=none; rua=mailto:you@domain — "
                          "وبعد أسبوعين من التقارير ارفعها لـ quarantine.", "dig"))
    elif "p=none" in dmarc[0].lower():
        findings.append(F("mail.dmarcnone", "medium", "DMARC على p=none",
                          "السياسة بتقول «راقب بس».",
                          "التقارير بتوصلك، لكن المزوّر لسه بيوصل.",
                          "ارفع السياسة لـ p=quarantine وبعدها p=reject.", "dig", dmarc[0][:200]))

    dkim_found = []
    for sel in DKIM_SELECTORS:
        rec = _dns_txt("%s._domainkey.%s" % (sel, host))
        if rec and any("v=dkim1" in r.lower() or "p=" in r for r in rec):
            dkim_found.append(sel)
            break
    if emit:
        emit("domain", "DKIM: %s" % (",".join(dkim_found) or "مفيش"))
    if not dkim_found:
        findings.append(F("mail.dkim", "medium", "مفيش DKIM",
                          "مفيش سجل DKIM على أي من السلكتورات الشائعة.",
                          "من غير DKIM الرسالة مش موقّعة، وسهل تتعدّل في الطريق.",
                          "فعّل DKIM من مزوّد البريد وانشر السجل.", "dig"))

    # نطاقات فرعية منسية
    subs = set()
    try:
        req = urllib.request.Request("https://crt.sh/?q=" + urllib.parse.quote("%." + host) + "&output=json",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=25) as r:
            data = json.loads(r.read().decode("utf-8", "ignore"))
        for row in data:
            for n in (row.get("name_value") or "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n.endswith(host) and n != host:
                    subs.add(n)
    except Exception as e:
        if emit:
            emit("domain", "crt.sh فشل: %s" % str(e)[:80])
    if emit:
        emit("domain", "%d نطاق فرعي من crt.sh" % len(subs))
    dangling = 0
    for s in sorted(subs)[:40]:
        try:
            socket.getaddrinfo(s, None)
        except socket.gaierror:
            dangling += 1
            findings.append(F("mail.dangling." + s.replace(".", "_"), "high",
                              "نطاق فرعي منسي: %s" % s,
                              "الاسم %s مسجّل في الشهادات لكن مش بيتحلّ لعنوان دلوقتي." % s,
                              "الأسماء دي بتتاخد بسهولة (subdomain takeover): حد يسجّل الخدمة "
                              "ويستضيف محتواه على نطاقك.",
                              "شيل سجل الدي إن إس، أو اربطه بخدمة شغالة.", "dns", s))
            if dangling >= 5:
                break
        except Exception:
            pass

    # بورتات المفروض مش تكون مفتوحة
    nmap = _tool("nmap", "NMAP_BIN", ["~/fenrir-tools/nmap", "~/mirsad-tools/nmap", "/usr/bin/nmap"])
    if nmap:
        datadir = os.environ.get("NMAP_DATADIR") or os.path.join(
            os.path.dirname(os.path.abspath(nmap)), "share", "nmap")
        if not os.path.isdir(datadir):
            datadir = "/usr/share/nmap"
        try:
            out = subprocess.run(
                [nmap, "-sT", "-Pn", "--datadir", datadir, "--host-timeout", "90s",
                 "-p", "21,23,25,110,143,445,993,995,1433,3306,3389,5432,6379",
                 "--open", "-oG", "-", host],
                capture_output=True, text=True, timeout=150)
            for line in out.stdout.splitlines():
                if "Ports:" not in line:
                    continue
                for part in line.split("Ports:")[1].split(","):
                    bits = part.strip().split("/")
                    if len(bits) >= 2 and bits[1] == "open":
                        port = int(bits[0])
                        sev, title = BAD_PORTS.get(port, ("medium", "بورت مفتوح"))
                        findings.append(F("mail.port.%d" % port, sev,
                                          "%s — %d" % (title, port),
                                          "البورت %d مفتوح على %s." % (port, host),
                                          "بورتات البريد وقواعد البيانات دي مش المفروض تبقى "
                                          "مفتوحة للعالم على نطاق بيعمل بريد بس.",
                                          "اقفل البورت من الفايروول.", "nmap", "%d/tcp open" % port))
        except Exception as e:
            if emit:
                emit("domain", "nmap فشل: %s" % str(e)[:80])
    return findings


# ======================================================================
SCANNERS = {
    "server": scan_server,
    "apk": scan_apk,
    "api": scan_api,
    "secrets": scan_secrets,
    "mail": scan_domain_mail,
}

KINDS = {
    "server": "سيرفر / IP",
    "apk": "تطبيق أندرويد (APK)",
    "api": "API",
    "secrets": "تسريب أسرار",
    "mail": "بريد ونطاق",
}


def run(kind, spec, emit=None):
    fn = SCANNERS.get(kind)
    if not fn:
        return [F("targets.kind", "high", "نوع هدف غير معروف",
                  "النوع %s مش مدعوم." % kind, "مفيش فاحص ليه.",
                  "اختار واحد من: %s" % ", ".join(SCANNERS), "targets")]
    return fn(spec, emit)
