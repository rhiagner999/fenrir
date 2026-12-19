# -*- coding: utf-8 -*-
"""محرّك الفحص: بيشغّل الأدوات الحقيقية ويبعت خروجها لايف للصفحة.

الطبقة الأساسية (الهيدرات، الكوكيز، الشهادة، الدي إن إس، المسارات الحساسة)
جاية من fahis.py. فوقيها nmap للمنافذ و nuclei للثغرات المعروفة.
"""
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET

import analyst
import fahis
import fixcfg
import rules
import targets as targets_mod
from stage2 import adapter as deep_adapter

PHASES = [
    ("web", "الاتصال والهيدرات", 11),
    ("tls", "الشهادة والتشفير", 5),
    ("dns", "الدي إن إس", 5),
    ("paths", "مسارات مكشوفة", 11),
    ("nmap", "المنافذ", 14),
    ("nuclei", "الثغرات المعروفة", 12),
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

NUCLEI_DIRS = ["http/misconfiguration", "http/exposures"]
NUCLEI_EXCLUDE = ("tech-detect,http-missing-security-headers,ssl-dns-names,"
                  "options-method,waf-detect,robots-txt,tls-version,deprecated-tls,"
                  "weak-cipher-suites,wildcard-tls,ssl-issuer,dns-waf-detect,"
                  "spf-record-detect,dmarc-detect,soa-detect,txt-fingerprint,"
                  "mx-fingerprint,aaaa-fingerprint,nameserver-fingerprint,"
                  "dnssec-detection,acme-challenge-detect")

SEV_ALIASES = {"high": "high", "medium": "medium", "low": "low",
               "info": "info", "good": "good", "critical": "critical"}


def find_tool(name, env_var, candidates):
    p = os.environ.get(env_var)
    if p and os.path.exists(p):
        return p
    p = shutil.which(name)
    if p:
        return p
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def _slug(text):
    t = re.sub(r"[^\w\u0600-\u06FF]+", "-", text or "").strip("-")
    return t[:40] or "x"


class Scan:
    def __init__(self, target, profile="full", kind="domain", spec=None):
        self.id = uuid.uuid4().hex[:12]
        self.target = target
        self.profile = profile
        self.kind = kind or "domain"
        self.spec = dict(spec or {})
        self.spec.setdefault("host", target)
        self.started_at = time.time()
        self.finished_at = None
        self.status = "running"
        self.percent = 0
        self.score = None
        self.counts = {}
        self.summary = None
        self.summary_source = None
        self.findings = []
        self.events = []
        self.meta = {"profile": profile, "tools": {}}
        self.authorize = None          # server puts GUARD.authorize here
        self._cond = threading.Condition()
        self._procs = []
        self._stopped = False
        self._seen = set()

    # ------------------------------------------------------------ events
    def emit(self, kind, **kw):
        ev = {"type": kind, "t": time.time(), **kw}
        with self._cond:
            self.events.append(ev)
            self._cond.notify_all()

    def log(self, tool, text):
        for line in str(text).rstrip("\n").split("\n"):
            if line.strip():
                self.emit("line", tool=tool, text=line[:2000])

    def wait_events(self, since, timeout=15.0):
        with self._cond:
            if len(self.events) <= since:
                self._cond.wait(timeout)
            return self.events[since:], len(self.events)

    def set_progress(self, percent, label=""):
        self.percent = max(self.percent, min(99, int(percent)))
        self.emit("progress", percent=self.percent, label=label)

    def add_finding(self, f):
        if not f.get("snippet"):
            try:
                f["snippet"] = fixcfg.for_finding(f) or ""
            except Exception:
                f["snippet"] = ""
        key = f.get("key") or _slug(f.get("title", ""))
        n = 1
        base = key
        while key in self._seen:
            n += 1
            key = "%s#%d" % (base, n)
        f["key"] = key
        self._seen.add(key)
        self.findings.append(f)
        self.emit("finding", finding=f)

    def stop(self):
        self._stopped = True
        for p in list(self._procs):
            try:
                p.terminate()
            except Exception:
                pass

    # ------------------------------------------------------------ run
    def run(self, root):
        try:
            self._run(root)
        except Exception as e:
            self.status = "failed"
            self.log("engine", "الفحص وقف: %s" % e)
            self.emit("failed", error=str(e))
        finally:
            self.finished_at = time.time()
            if self.status == "running":
                self.status = "done"
            if self.score is None:
                self.score = 0 if self.meta.get("unreachable") else compute_score(self.findings)
            self.counts = count_severities(self.findings)
            self.emit("done", scan=self.snapshot())

    def _run(self, root):
        if self.kind != "domain":
            return self._run_target(root)
        fahis.DELAY = 1.0 if self.profile == "full" else 0.35
        bare, host = fahis.clean_host(self.target)
        self.meta["host"] = host
        self._hook()
        base = 0
        weights = {p[0]: p[2] for p in PHASES}

        # ---------------------------------------------- web
        self._phase_start("web", "الاتصال والهيدرات")
        resp = self._connect(host, bare)
        if resp is None:
            self._phase_done("web", 0)
            base += weights["web"]
            self.set_progress(base, "الموقع مش بيرد")
            self._dns_phase(bare, host, base, weights["dns"])
            base += weights["dns"]
            deep_adapter.skip_all(self)
            self.set_progress(base, "خلص")
            self._finish(root, host)
            return
        found = []
        for name, fn in (("headers", lambda: fahis.check_headers(resp)),
                         ("cookies", lambda: fahis.check_cookies(resp)),
                         ("https", lambda: fahis.check_https_redirect(host, resp))):
            if self._stopped:
                return
            try:
                res = fn()
                self.log("http", "%s: %d" % (name, len(res)))
                found.extend(res)
            except Exception as e:
                self.log("http", "%s فشل: %s" % (name, e))
        for f in found:
            self.add_finding(self._map(f))
        self._phase_done("web", len(found))
        base += weights["web"]
        self.set_progress(base, "الهيدرات")

        # ---------------------------------------------- tls
        if self._stopped:
            return
        self._phase_start("tls", "الشهادة والتشفير")
        found = []
        try:
            probe = fahis.tls_probe(host)
            tls_findings, cert = fahis.check_tls(host, probe, self.meta.get("cert_invalid", ""))
            self.meta["cert"] = cert
            self.meta["tls_versions"] = probe.get("versions", {})
            found = tls_findings
            vers = probe.get("versions", {}) or {}
            self.log("tls", "protocols: " + " ".join("%s%s" % (k.replace("TLS ", ""), "+" if v else "-") for k, v in vers.items()))
        except Exception as e:
            self.log("tls", "فحص الشهادة فشل: %s" % e)
        for f in found:
            self.add_finding(self._map(f))
        self._phase_done("tls", len(found))
        base += weights["tls"]
        self.set_progress(base, "الشهادة")

        # ---------------------------------------------- dns
        if self._stopped:
            return
        self._dns_phase(bare, host, base, weights["dns"])
        base += weights["dns"]

        # ---------------------------------------------- paths
        if self._stopped:
            return
        self._phase_start("paths", "مسارات مكشوفة")
        found = []
        try:
            found = fahis.check_paths(resp.url, host, bare)
            self.log("paths", "open paths: %d" % len(found))
        except Exception as e:
            self.log("paths", "فحص المسارات فشل: %s" % e)
        for f in found:
            self.add_finding(self._map(f))
        self._phase_done("paths", len(found))
        base += weights["paths"]
        self.set_progress(base, "المسارات")

        # ---------------------------------------------- nmap
        if self._stopped:
            return
        self._phase_start("nmap", "المنافذ")
        found = self._nmap(root, base, weights["nmap"])
        for f in found:
            self.add_finding(f)
        self._phase_done("nmap", len(found))
        base += weights["nmap"]
        self.set_progress(base, "المنافذ")

        # ---------------------------------------------- nuclei
        if self._stopped:
            return
        self._phase_start("nuclei", "الثغرات المعروفة")
        found = self._nuclei(root, base, weights["nuclei"])
        for f in found:
            if f:
                self.add_finding(f)
        self._phase_done("nuclei", len(found))
        base += weights["nuclei"]
        self.set_progress(base, "الثغرات المعروفة")

        # ---------------------------------------------- deep (stage 2)
        if self._stopped:
            return
        deep_adapter.run_deep(self, root)
        base += sum(weights.get(k, 0) for k in
                    ("session", "crawl", "subdomains", "js", "deepweb",
                     "services", "cve", "inject", "proof"))
        self.set_progress(min(99, base), "خلص")

        self._finish(root, host)

    # ------------------------------------------------------------ pieces
    def _connect(self, host, bare):
        self.log("http", "GET https://%s/" % host)
        resp = fahis.http_get("https://%s/" % host)
        if not resp.ok and "شهادة" in (resp.error or ""):
            self.meta["cert_invalid"] = resp.error
            alt = fahis.http_get("https://%s/" % host, ctx=fahis.make_context(verify=False))
            if alt.ok:
                resp = alt
        if resp.ok:
            resp, chain = fahis.follow_redirects(resp, bare)
            self.meta["chain"] = chain
            self.meta["url"] = resp.url
            self.meta["status"] = resp.status
            self.log("http", "OK %s · %s" % (resp.status, resp.url))
            return resp
        plain = fahis.http_get("http://%s/" % host)
        if plain.ok:
            self.meta["url"] = plain.url
            self.meta["status"] = plain.status
            self.log("http", "HTTPS failed, HTTP %s" % plain.status)
            return plain
        self.meta["error"] = resp.error or plain.error or "الموقع مردّش"
        self.meta["unreachable"] = True
        self.log("http", "الموقع مش بيرد: %s" % self.meta["error"])
        self.add_finding({
            "key": "web.unreachable",
            "severity": "high",
            "title": "الموقع مش بيرد",
            "what": "مقدرناش نوصل للموقع على HTTPS ولا HTTP: %s" % self.meta["error"],
            "why": "من غير رد مفيش فحص كامل، وممكن يكون الموقع واقع فعلاً أو الدومين مش مربوط صح.",
            "fix": "اتأكد إن الدومين شغال ومربوط على الاستضافة الصح، وبعدها افحص تاني.",
            "tool": "checks",
            "evidence": self.meta["error"][:200],
        })
        return None

    def _dns_phase(self, bare, host, base, weight):
        self._phase_start("dns", "الدي إن إس")
        found = []
        try:
            dns_findings, details = fahis.check_dns(bare, host)
            self.meta["dns"] = details
            found = dns_findings
        except Exception as e:
            self.log("dns", "فحص الدي إن إس فشل: %s" % e)
        for f in found:
            self.add_finding(self._map(f))
        self._phase_done("dns", len(found))
        self.set_progress(base + weight, "الدي إن إس")

    def _run_target(self, root):
        """فحص نوع هدف واحد (سيرفر / APK / API / أسرار / بريد)."""
        label = targets_mod.KINDS.get(self.kind, self.kind)
        self.meta["kind"] = self.kind
        self._phase_start(self.kind, label)
        self.set_progress(6, label)
        found = []
        try:
            found = targets_mod.run(self.kind, self.spec, emit=self.log)
        except Exception as e:
            self.log(self.kind, "الفحص وقف: %s" % e)
            found = [targets_mod.F("%s.error" % self.kind, "high", "الفحص مقدرش يكمل",
                                   str(e)[:300], "حصل خطأ أثناء الفحص.",
                                   "راجع المدخلات وجرّب تاني.", self.kind)]
        if self._stopped:
            self.status = "stopped"
            return
        for f in found:
            self.add_finding(f)
        self._phase_done(self.kind, len(found))
        self.set_progress(90, label)
        self._finish(root, self.target)

    def _finish(self, root, host):
        if self._stopped:
            self.status = "stopped"
            return
        self.counts = count_severities(self.findings)
        if self.meta.get("unreachable"):
            self.score = 0
        else:
            self.score = compute_score(self.findings)
        self.set_progress(97, "المحلل بيكتب الملخّص")
        result = analyst.summarize(root, host, self.findings, self.score)
        self.summary = result["text"]
        self.summary_source = result["source"]
        if result.get("note"):
            self.meta["summary_note"] = result["note"]
        self.emit("summary", text=self.summary, source=self.summary_source,
                  note=result.get("note"))
        self.set_progress(100, "خلص")

    def _phase_start(self, key, label):
        self.emit("phase", phase=key, state="start", label=label)

    def _phase_done(self, key, count):
        self.emit("phase", phase=key, state="done", found=count)

    def _hook(self):
        """يلفّ http_get و dns_query عشان كل طلب يظهر لايف في الطرفية."""
        orig_get = fahis.http_get
        orig_dns = fahis.dns_query

        def logged_get(url, *a, **k):
            if self._stopped:
                raise RuntimeError("اتوقف")
            self.log("http", "GET " + url)
            r = orig_get(url, *a, **k)
            if r.ok:
                self.log("http", "  -> %s · %s B · %ss" % (r.status, len(r.body), r.elapsed))
            else:
                self.log("http", "  فشل: %s" % r.error)
            return r

        def logged_dns(name, qtype, *a, **k):
            if self._stopped:
                raise RuntimeError("اتوقف")
            self.log("dns", "%s %s" % (qtype, name))
            res = orig_dns(name, qtype, *a, **k)
            if res:
                self.log("dns", "  → " + ", ".join(str(v)[:80] for _, v in res[:4]))
            return res

        fahis.http_get = logged_get
        fahis.dns_query = logged_dns

    def _map(self, f):
        sev = SEV_ALIASES.get(str(f.get("severity", "")).lower(), "info")
        return {
            "key": "web.%s.%s" % (f.get("area", "x"), _slug(f.get("title"))),
            "severity": sev,
            "title": f.get("title") or "",
            "what": f.get("what") or "",
            "why": f.get("why") or "",
            "fix": f.get("fix") or "",
            "tool": "checks",
            "evidence": (f.get("evidence") or f.get("snippet") or "")[:400],
        }

    # ------------------------------------------------------------ nmap
    def _nmap(self, root, base, weight):
        nmap = find_tool("nmap", "NMAP_BIN",
                         [os.path.expanduser("~/fenrir-tools/nmap"), os.path.expanduser("~/mirsad-tools/nmap"), "/usr/bin/nmap",
                          "/usr/local/bin/nmap"])
        if not nmap:
            self.log("nmap", "nmap مش متثبت — تخطّينا فحص المنافذ.")
            self.emit("phase", phase="nmap", state="skip")
            return []
        datadir = os.environ.get("NMAP_DATADIR") or os.path.join(
            os.path.dirname(os.path.abspath(nmap)), "share", "nmap")
        if not os.path.isdir(datadir):
            datadir = "/usr/share/nmap"
        xml_path = os.path.join(root, "data", "tmp-%s.xml" % self.id)
        os.makedirs(os.path.dirname(xml_path), exist_ok=True)
        cmd = [nmap, "-sT", "-Pn", "-v", "--stats-every", "8s", "--datadir", datadir,
               "--top-ports", "200" if self.profile == "full" else "100",
               "--max-rate", "500", "--host-timeout", "240s",
               "-oX", xml_path, self.meta.get("host") or self.target]
        self.meta["tools"]["nmap"] = os.path.basename(nmap)
        self.log("nmap", "$ " + " ".join(cmd[1:]))
        started = time.time()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)
        self._procs.append(proc)
        for line in proc.stdout:
            if self._stopped:
                break
            self.log("nmap", line)
            el = time.time() - started
            self.set_progress(base + weight * min(0.95, el / 45.0), "المنافذ")
        proc.wait()
        if proc in self._procs:
            self._procs.remove(proc)
        if self._stopped:
            return []
        self.log("nmap", "done in %.1fs" % (time.time() - started))
        return self._parse_nmap(xml_path)

    def _parse_nmap(self, path):
        out = []
        if not os.path.exists(path):
            return out
        try:
            tree = ET.parse(path)
        except Exception as e:
            self.log("nmap", "مش قادر أقرا نتيجة nmap: %s" % e)
            return out
        generic = 0
        ports = []
        for port in tree.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            num = int(port.get("portid"))
            ports.append(num)
            svc = port.find("service")
            name = svc.get("name") if svc is not None else "?"
            product = (svc.get("product") or "") if svc is not None else ""
            version = (svc.get("version") or "") if svc is not None else ""
            sev, title, what, why, fix = rules.for_port(num)
            if num not in rules.PORT_RULES:
                generic += 1
                if generic > 3:
                    continue
            ev = "%d/tcp open · %s" % (num, name)
            if product:
                ev += " · %s %s" % (product, version)
            out.append({
                "key": "port.%d" % num,
                "severity": sev,
                "title": "%s — %d" % (title, num),
                "what": what, "why": why, "fix": fix,
                "tool": "nmap", "evidence": ev.strip(),
            })
        self.meta["open_ports"] = ports
        self.log("nmap", "open ports: %d" % len(out))
        return out

    # ------------------------------------------------------------ nuclei
    def _nuclei(self, root, base, weight):
        nuclei = find_tool("nuclei", "NUCLEI_BIN",
                           [os.path.expanduser("~/fenrir-tools/nuclei"), os.path.expanduser("~/mirsad-tools/nuclei")])
        if not nuclei:
            self.log("nuclei", "nuclei مش متثبت — تخطّينا فحص الثغرات.")
            self.emit("phase", phase="nuclei", state="skip")
            return []
        tpl_root = os.environ.get("NUCLEI_TEMPLATES") or (
            os.path.expanduser("~/fenrir-tools/tpl") if os.path.isdir(os.path.expanduser("~/fenrir-tools/tpl"))
            else os.path.expanduser("~/mirsad-tools/tpl"))
        if not os.path.isdir(tpl_root):
            self.log("nuclei", "مجلد التمبليتس مش موجود (%s)." % tpl_root)
            self.emit("phase", phase="nuclei", state="skip")
            return []
        dirs = []
        for d in NUCLEI_DIRS:
            p = os.path.join(tpl_root, d)
            if os.path.isdir(p):
                dirs.extend(["-t", p])
        if not dirs:
            return []
        cmd = [nuclei, "-u", "https://" + (self.meta.get("host") or self.target),
               "-jsonl", "-silent", "-nc", "-rl", "80",
               "-etags", "intrusive,fuzz,dos,brute-force,headless,tech,detect,discovery,fingerprint,enum",
               "-exclude-id", NUCLEI_EXCLUDE,
               "-H", "User-Agent: Fenrir/1.1 (authorized scan)",
               "-timeout", "8", "-retries", "0", "-stats", "-si", "5"] + dirs
        cmd.extend(["-severity", "critical,high,medium,low" if self.profile == "full"
                    else "critical,high,medium"])
        self.meta["tools"]["nuclei"] = os.path.basename(nuclei)
        self.log("nuclei", "$ nuclei -u https://%s · %s" % (self.meta.get("host"), ", ".join(NUCLEI_DIRS)))
        started = time.time()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, bufsize=1)
        self._procs.append(proc)
        found = []

        def read_err():
            for line in proc.stderr:
                if self._stopped:
                    break
                line = line.strip()
                if line:
                    self.log("nuclei", line)

        th = threading.Thread(target=read_err, daemon=True)
        th.start()
        for line in proc.stdout:
            if self._stopped:
                break
            line = line.strip()
            if not line.startswith("{"):
                if line:
                    self.log("nuclei", line)
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            f = self._nuclei_finding(obj)
            if f:
                found.append(f)
                self.add_finding(f)
            el = time.time() - started
            self.set_progress(base + weight * min(0.95, el / 90.0), "الثغرات المعروفة")
        proc.wait()
        th.join(timeout=3)
        if proc in self._procs:
            self._procs.remove(proc)
        self.log("nuclei", "done in %.1fs · %d matched" % (time.time() - started, len(found)))
        return found

    def _nuclei_finding(self, obj):
        info = obj.get("info") or {}
        tid = obj.get("template-id") or ""
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]
        sev = (info.get("severity") or "medium").lower()
        name = info.get("name") or tid
        sev, title, what, why, fix = rules.for_nuclei(tid, tags, name, sev)
        if str(sev).lower() == "info":
            self.log("nuclei", "  info-only template: %s (not counted)" % (tid or name))
            return None
        evidence = obj.get("matched-at") or obj.get("host") or ""
        if obj.get("matcher-name"):
            evidence += " · " + str(obj["matcher-name"])
        return {
            "key": "nuclei." + (tid or _slug(name)),
            "severity": SEV_ALIASES.get(sev, "medium"),
            "title": "%s — %s" % (title, tid or name),
            "what": what, "why": why, "fix": fix,
            "tool": "nuclei",
            "evidence": evidence[:300],
        }

    # ------------------------------------------------------------ output
    def snapshot(self):
        return {
            "id": self.id,
            "target": self.target,
            "status": self.status,
            "percent": self.percent,
            "score": self.score,
            "counts": self.counts or count_severities(self.findings),
            "findings": self.findings,
            "summary": self.summary,
            "summary_source": self.summary_source,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration": (self.finished_at or time.time()) - self.started_at,
            "profile": self.profile,
            "meta": self.meta,
        }


def count_severities(findings):
    c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "good": 0}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


AREA_WEIGHT = {"headers": 30, "tls": 25, "paths": 20, "cookies": 10, "dns": 10,
               "https": 5, "ports": 15, "nuclei": 25,
               "expose": 18, "webx": 10, "services": 12, "cve": 30, "inject": 30,
               "session": 4, "sub": 10, "js": 12}
AREA_PENALTY = {"critical": 40, "high": 22, "medium": 13, "low": 6, "info": 0, "good": 0}


def area_of(key):
    key = key or ""
    if key.startswith("port."):
        return "ports"
    if key.startswith("nuclei."):
        return "nuclei"
    for prefix in ("expose", "webx", "svc", "cve", "inject", "session", "sub", "js"):
        if key.startswith(prefix + "."):
            return "services" if prefix == "svc" else prefix
    parts = key.split(".")
    if len(parts) >= 3 and parts[0] == "web":
        return parts[1]
    return "https"


def compute_score(findings):
    """تقييم بوزن المناطق: كل منطقة بتبدأ من ١٠٠ وتنقص، والتقييم متوسط موزون.

    الطريقة دي بتفضل عادلة: موقع سليم في الشهادة ووحش في الهيدرات مش بياخد صفر.
    """
    areas = {}
    for f in findings:
        a = area_of(f.get("key"))
        areas.setdefault(a, 0.0)
        areas[a] += AREA_PENALTY.get(f["severity"], 0)
    if not areas:
        return 100
    total = 0.0
    weight_sum = 0.0
    for a, penalty in areas.items():
        w = AREA_WEIGHT.get(a, 10)
        total += max(0.0, 100.0 - penalty) * w
        weight_sum += w
    if not weight_sum:
        return 100
    return max(0, min(100, int(round(total / weight_sum))))
