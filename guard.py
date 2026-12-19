# -*- coding: utf-8 -*-
"""حواجز الأمان: قايمة الأهداف المسموحة، حدود المعدّل، ومنع العناوين الداخلية."""
import ipaddress
import json
import os
import socket
import threading
import time

DEFAULT_LIMITS = {
    "min_seconds_between_scans": 15,
    "max_scans_per_hour": 20,
}


class GuardError(Exception):
    pass


class Guard:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.last_scan_at = 0.0
        self.recent = []  # timestamps
        self._load()

    # ---------------------------------------------------------------- targets
    def _load(self):
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        else:
            data = {"targets": [], "limits": DEFAULT_LIMITS}
        self.targets = data.get("targets", [])
        self.limits = {**DEFAULT_LIMITS, **data.get("limits", {})}

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"targets": self.targets, "limits": self.limits}, fh,
                      ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    def list_targets(self):
        return list(self.targets)

    def add_target(self, host, note="", added_by="app", confirmed_at=0):
        """نفس الفحص بالظبط. الزيادة الوحيدة: بنسجّل مين ضاف الهدف وامتى أكّد إنه بتاعه."""
        host = normalize_host(host)
        if not host:
            raise GuardError("العنوان مش صالح. اكتب اسم الموقع زي example.com")
        if any(t["host"] == host for t in self.targets):
            raise GuardError("الموقع ده مضاف بالفعل.")
        ip_ok, ips = public_addresses(host)
        if not ip_ok:
            raise GuardError(ips)
        self.targets.append({"host": host, "note": note, "added_at": int(time.time()),
                             "added_by": added_by or "app",
                             "confirmed_at": int(confirmed_at or time.time())})
        self._save()
        return {"host": host, "note": note, "resolved": ips}

    def remove_target(self, host):
        host = normalize_host(host)
        before = len(self.targets)
        self.targets = [t for t in self.targets if t["host"] != host]
        if len(self.targets) == before:
            raise GuardError("الموقع مش موجود في القايمة.")
        self._save()

    # ---------------------------------------------------------------- checks
    def authorize(self, host):
        host = normalize_host(host)
        if not host:
            raise GuardError("العنوان مش صالح.")
        allowed = None
        for t in self.targets:
            h = t["host"]
            if host == h or host.endswith("." + h):
                allowed = h
                break
        if not allowed:
            raise GuardError(
                "الموقع ده مش في قايمة الأهداف. ضيفه الأول من شاشة الأهداف. "
                "مِرصاد مبيفحصش أي حاجة مش انت ضفتها بنفسك."
            )
        ok, ips = public_addresses(host)
        if not ok:
            raise GuardError(ips)
        return {"host": host, "matched": allowed, "resolved": ips}

    def rate_check(self):
        now = time.time()
        with self.lock:
            gap = now - self.last_scan_at
            need = float(self.limits.get("min_seconds_between_scans", 15))
            if self.last_scan_at and gap < need:
                raise GuardError("استنى %.0f ثانية بين كل فحص والتاني." % (need - gap))
            self.recent = [t for t in self.recent if now - t < 3600]
            cap = int(self.limits.get("max_scans_per_hour", 20))
            if len(self.recent) >= cap:
                raise GuardError("وصلت لحد %d فحص في الساعة. استنى شوية." % cap)
            self.last_scan_at = now
            self.recent.append(now)


def normalize_host(raw):
    if not raw:
        return ""
    h = str(raw).strip().lower()
    for pre in ("https://", "http://"):
        if h.startswith(pre):
            h = h[len(pre):]
    h = h.split("/")[0].split("?")[0].split("#")[0]
    if "@" in h:
        h = h.split("@")[-1]
    if ":" in h and not h.count(":") > 1:
        h = h.split(":")[0]
    h = h.strip(".")
    if not h or len(h) > 253:
        return ""
    if " " in h:
        return ""
    ok = all(c.isalnum() or c in ".-_" for c in h)
    if not ok or "." not in h:
        return ""
    return h


def public_addresses(host):
    """يرجّع (True, [ips]) لو كل العناوين عامة، وإلا (False, رسالة)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, "مش قادر أحلّ اسم الموقع. اتأكد من الاسم أو من اتصال الإنترنت."
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        return False, "مفيش عنوان IP للنطاق ده."
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            continue
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
            return False, ("النطاق ده بيشاور على عنوان داخلي (%s). "
                           "مِرصاد مبيلمسش الشبكة الداخلية." % ip)
    return True, ips
