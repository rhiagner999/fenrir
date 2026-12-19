"""Service and version detection.

Two layers:
  1. A pure-Python TCP connect probe with a tiny banner read, so the check works
     even when nmap is not installed on the host.
  2. nmap -sV (version-light) on the ports that are already open, parsed from
     XML. Only the ports we already know are open are handed to nmap, so this
     stays cheap on a 0.1-CPU free instance.

Read-only: connect, read the greeting, close. The only protocol interaction is a
single read command on services that announce themselves unauthenticated
(Redis PING, Memcached stats, Elasticsearch root document) - all of which are
reads, and all of which are the proof itself.
"""

from __future__ import annotations

import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from ..model import Finding, Scope

# A short, high-signal list. The app's nmap pass covers the top 200 ports; this
# list is the fallback and the source of the version probes.
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
    1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432, 5900, 6379,
    8000, 8080, 8443, 8888, 9200, 11211, 27017,
]

HTTP_PORTS = {80, 3000, 8000, 8080, 8443, 8888}

# product pattern -> (min acceptable version, why it matters)
EOL_RULES: List[Tuple[str, str, str]] = [
    (r"apache httpd", "2.4.0", "خط 2.2 وقف دعمه من 2017"),
    (r"nginx", "1.18.0", "الخطوط القديمة من nginx وقف دعمها"),
    (r"openssh", "8.0", "إصدارات OpenSSH القديمة فيها ثغرات مصادقة معروفة"),
    (r"php", "7.4.0", "PHP أقل من 7.4 وقف دعمه"),
    (r"mysql", "8.0.0", "MySQL 5.x وقف دعمه"),
    (r"postgresql", "12.0", "PostgreSQL أقل من 12 وقف دعمه"),
    (r"microsoft-iis", "10.0", "IIS قديم وقف دعمه"),
    (r"openssl", "1.1.1", "OpenSSL 1.0/1.1 وقف دعمه"),
]


@dataclass
class Service:
    port: int
    name: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    extra: Dict[str, str] = field(default_factory=dict)

    def label(self) -> str:
        bits = [b for b in (self.product, self.version) if b]
        return " ".join(bits) if bits else (self.name or "خدمة")


def _connect(host: str, port: int, timeout: float) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def probe_ports(scope: Scope, host: str, ports: Optional[List[int]] = None,
                timeout: float = 2.0, workers: int = 8) -> List[int]:
    ports = ports or COMMON_PORTS
    open_ports: List[int] = []
    lock = threading.Lock()
    queue = list(ports)

    def work():
        while True:
            with lock:
                if not queue:
                    return
                p = queue.pop(0)
            if scope.stopped():
                return
            if _connect(host, p, timeout):
                with lock:
                    open_ports.append(p)

    threads = [threading.Thread(target=work, daemon=True) for _ in range(min(workers, len(ports)))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout + 1)
    return sorted(open_ports)


def _read_banner(host: str, port: int, send: bytes = b"", timeout: float = 2.5) -> str:
    try:
        s = socket.create_connection((host, port), timeout=timeout)
    except Exception:
        return ""
    try:
        if send:
            s.sendall(send)
        s.settimeout(timeout)
        data = s.recv(600)
        return data.decode("utf-8", "replace").strip()
    except Exception:
        return ""
    finally:
        try:
            s.close()
        except Exception:
            pass


def unauth_read_probes(scope: Scope, host: str, open_ports: List[int]) -> List[Finding]:
    """One read per service that is famous for answering without a password."""
    out: List[Finding] = []
    if 6379 in open_ports:
        reply = _read_banner(host, 6379, send=b"PING\r\n")
        if reply.startswith("+PONG"):
            out.append(Finding(
                check="services", severity="critical",
                title_ar="Redis مفتوح من غير باسورد",
                what_ar="بورت 6379 بيرد على PING من غير أي مصادقة.",
                why_ar="Redis المكشوف بيسمح بقراءة وكتابة كل الداتا، وكتير بيتستخدم "
                       "للكتابة على السيرفر نفسه. ده أخطر اكتشاف في الفحص.",
                fix_ar="اقفل البورت من الفايروول، فعّل requirepass، واقصر الوصول على الشبكة الداخلية.",
                evidence="TCP %s:6379 · PING -> %s" % (host, reply[:40]),
                url="tcp://%s:6379" % host))
    if 11211 in open_ports:
        reply = _read_banner(host, 11211, send=b"stats\r\n")
        if "STAT " in reply:
            out.append(Finding(
                check="services", severity="high",
                title_ar="Memcached مفتوح من غير حماية",
                what_ar="بورت 11211 بيرد على stats من غير مصادقة.",
                why_ar="بيسرّب داتا الجلسات، وبيتستخدم في هجمات تضخيم DDoS على غيرك.",
                fix_ar="اقفله واقصره على localhost.",
                evidence="TCP %s:11211 · stats -> %s" % (host, reply[:60].replace("\n", " ")),
                url="tcp://%s:11211" % host))
    if 9200 in open_ports:
        reply = _read_banner(host, 9200,
                             send=b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n" % host.encode())
        if "cluster_name" in reply or '"name"' in reply and "version" in reply:
            out.append(Finding(
                check="services", severity="critical",
                title_ar="Elasticsearch مفتوح من غير حماية",
                what_ar="بورت 9200 بيرجع وصف العنقود من غير مصادقة.",
                why_ar="كل الداتا المتفهرسة بتتقرا وتتعدل من غير باسورد.",
                fix_ar="اقفله من الفايروول وفعّل الأمان في Elasticsearch.",
                evidence="TCP %s:9200 · GET / -> %s" % (host, reply[:80].replace("\n", " ")),
                url="http://%s:9200/" % host))
    return out


def _parse_version(text: str) -> Tuple[str, str]:
    """'Apache httpd 2.4.29' -> ('Apache httpd', '2.4.29')."""
    t = (text or "").strip()
    m = re.match(r"^(.*?)[\s/]+v?(\d+(?:\.\d+){0,3}[a-z]?\d*)\s*$", t, re.I)
    if m:
        return m.group(1).strip(), m.group(2)
    return t, ""


def _vtuple(v: str) -> Tuple[int, ...]:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums[:4]) or (0,)


def _is_older(found: str, minimum: str) -> bool:
    a, b = _vtuple(found), _vtuple(minimum)
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return a < b


def nmap_version_scan(scope: Scope, host: str, ports: List[int], nmap_bin: str,
                      datadir: str = "", host_timeout: int = 90) -> List[Service]:
    if not ports or not nmap_bin or not os.path.exists(nmap_bin):
        return []
    fd, xml_path = tempfile.mkstemp(prefix="fenrir-sv-", suffix=".xml")
    os.close(fd)
    cmd = [nmap_bin, "-sT", "-Pn", "-sV", "--version-light", "-T3",
           "-p", ",".join(str(p) for p in ports[:40]),
           "--host-timeout", "%ds" % host_timeout,
           "--max-rate", "200", "-oX", xml_path]
    if datadir and os.path.isdir(datadir):
        cmd[1:1] = ["--datadir", datadir]
    cmd.append(host)
    try:
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=host_timeout + 20, check=False)
    except Exception:
        return []
    services: List[Service] = []
    try:
        tree = ET.parse(xml_path)
        for port in tree.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            if svc is None:
                continue
            product = svc.get("product") or ""
            version = svc.get("version") or ""
            if not product and not version:
                continue
            services.append(Service(
                port=int(port.get("portid")),
                name=svc.get("name") or "",
                product=product, version=version))
    except Exception:
        pass
    finally:
        try:
            os.unlink(xml_path)
        except Exception:
            pass
    return services


def version_findings(scope: Scope, services: List[Service]) -> List[Finding]:
    out: List[Finding] = []
    for s in services:
        if not s.product and not s.version:
            continue
        label = s.label()
        out.append(Finding(
            check="services", severity="low",
            title_ar="إصدار الخدمة ظاهر — %s" % label,
            what_ar="الخدمة على بورت %d بترد باسمها وإصدارها: %s." % (s.port, label),
            why_ar="الإصدار الظاهر بيوفر على المهاجم خطوة: بيدوّر على ثغرات الإصدار ده "
                   "بالاسم بدل ما يخمّن. مش ثغرة بحد ذاته.",
            fix_ar="حدّث الخدمة لآخر إصدار، وأخفِ الإصدار من الترويسات لو السيرفر بيسمح.",
            evidence="%d/tcp · %s" % (s.port, label),
            url="tcp://%s:%d" % (scope.host, s.port),
            extra={"port": str(s.port)}))
        for pattern, minimum, why in EOL_RULES:
            if re.search(pattern, s.product, re.I) and s.version and _is_older(s.version, minimum):
                out.append(Finding(
                    check="services", severity="medium",
                    title_ar="إصدار قديم وقف دعمه — %s" % label,
                    what_ar="%s على بورت %d إصداره %s، وأقل من %s." % (
                        s.product, s.port, s.version, minimum),
                    why_ar="%s. الإصدارات القديمة مالهاش تحديثات أمان، فأي ثغرة تتكشف فيها بتفضل مفتوحة." % why,
                    fix_ar="حدّث %s لآخر إصدار مدعوم." % s.product,
                    evidence="%d/tcp · %s" % (s.port, label),
                    url="tcp://%s:%d" % (scope.host, s.port),
                    extra={"port": str(s.port)}))
                break
    return out


def run(scope: Scope, host: str, known_open_ports: List[int], nmap_bin: str = "",
        datadir: str = "", log=None) -> Tuple[List[Finding], List[Service], List[int]]:
    """Returns (findings, detected services, open ports)."""
    findings: List[Finding] = []
    open_ports = list(known_open_ports or [])
    if not open_ports:
        if log:
            log("stage2", "nmap مش متاح — بعمل فحص منافذ داخلي على %d بورت" % len(COMMON_PORTS))
        open_ports = probe_ports(scope, host)
        if log:
            log("stage2", "منافذ مفتوحة: %s" % (", ".join(map(str, open_ports)) or "مفيش"))

    findings.extend(unauth_read_probes(scope, host, open_ports))

    services: List[Service] = []
    if open_ports:
        if nmap_bin:
            services = nmap_version_scan(scope, host, open_ports, nmap_bin, datadir)
            if log:
                log("stage2", "nmap -sV على %d بورت: %d خدمة بإصدار" % (
                    len(open_ports), len(services)))
        if not services:
            # banner fallback: no nmap, or nmap found no version
            for p in open_ports[:12]:
                b = _read_banner(host, p)
                if not b:
                    continue
                first = b.splitlines()[0][:120]
                product, version = _parse_version(first)
                services.append(Service(port=p, name="", product=product,
                                        version=version, banner=first))
            if log and services:
                log("stage2", "بانر مباشر: %d خدمة" % len(services))

    findings.extend(version_findings(scope, services))
    return findings, services, open_ports
