#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""فينرير — سيرفر محلي. بايثون ستاندرد لايبراري بس، من غير أي pip install.

    python3 server.py            # http://127.0.0.1:8000
    python3 server.py --port 9000
"""
import argparse
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import analyst
import engine
import guard
import rules
import scheduler as scheduler_mod
import share
import store
from stage2.secrets import mask_snapshot
from stage2.auth import AuthSpec

ROOT = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(ROOT, "static")
DATA = os.path.join(ROOT, "data")

GUARD = guard.Guard(os.path.join(ROOT, "targets.json"))
_DB = os.path.join(DATA, "fenrir.db")
if not os.path.exists(_DB) and os.path.exists(os.path.join(DATA, "mirsad.db")):
    _DB = os.path.join(DATA, "mirsad.db")  # ترحيل: بنقرا قاعدة البيانات القديمة لو موجودة
STORE = store.Store(_DB)
SCHEDULER = scheduler_mod.Scheduler(STORE, lambda target, profile: launch_scan(target, profile))
SCANS = {}
SCANS_LOCK = threading.Lock()
MAX_KEEP = 30


def launch_scan(target, profile="full", confirmed=False, note="", auth_spec=None,
                origin="manual", kind="domain", spec=None):
    spec = dict(spec or {})
    if kind in ("apk", "secrets"):
        # ملفات محلية: مفيش اتصال بهدف خارجي، فالقايمة مش بتنطبق
        GUARD.rate_check()
        sc = engine.Scan(target, profile, kind=kind, spec=spec)
        sc.authorize = GUARD.authorize
        sc.meta["resolved"] = []
        sc.meta["matched_target"] = target
        sc.meta["confirmed_authorised"] = True
        sc.meta["origin"] = origin
        sc.meta["target_record"] = None
        with SCANS_LOCK:
            SCANS[sc.id] = sc

        def runner_local():
            sc.run(ROOT)
            try:
                STORE.save_scan(sc.snapshot())
            except Exception as e:
                sc.log("engine", "مش قادر أحفظ الفحص: %s" % e)

        threading.Thread(target=runner_local, daemon=True).start()
        return sc
    """Create and start a scan. Returns the Scan object. Raises guard.GuardError."""
    added = None
    try:
        auth = GUARD.authorize(target)
    except guard.GuardError:
        # هدف جديد: الخطوة الواحدة اللي طلبها صاحب الموقع. الحاجز نفسه ما اتلمسش.
        if not confirmed:
            raise
        added = GUARD.add_target(target, note, added_by="app",
                                 confirmed_at=int(time.time()))
        auth = GUARD.authorize(target)
    GUARD.rate_check()
    sc = engine.Scan(auth["host"], profile, kind=kind, spec=spec)
    sc.authorize = GUARD.authorize
    if auth_spec is not None:
        sc._auth_spec = auth_spec
    sc.meta["resolved"] = auth["resolved"]
    sc.meta["matched_target"] = auth["matched"]
    sc.meta["confirmed_authorised"] = bool(confirmed)
    sc.meta["origin"] = origin
    sc.meta["target_record"] = _target_record(auth["matched"], added)
    with SCANS_LOCK:
        SCANS[sc.id] = sc
        if len(SCANS) > MAX_KEEP:
            for old in sorted(SCANS.values(), key=lambda s: s.started_at)[:-MAX_KEEP]:
                if old.status != "running":
                    SCANS.pop(old.id, None)

    def runner():
        sc.run(ROOT)
        try:
            previous = STORE.previous_scan(sc.target, sc.id)
            snap = sc.snapshot()
            snap.setdefault("meta", {})["diff"] = scheduler_mod.diff_findings(
                previous, snap.get("findings") or [])
            STORE.save_scan(snap)
        except Exception as e:
            sc.log("engine", "مش قادر أحفظ الفحص: %s" % e)

    threading.Thread(target=runner, daemon=True).start()
    return sc


def _target_record(matched, added=None):
    for t in GUARD.list_targets():
        if t["host"] == matched:
            return {"host": t["host"], "note": t.get("note") or "",
                    "added_at": int(t.get("added_at") or 0),
                    "added_by": t.get("added_by") or "app",
                    "confirmed_at": int(t.get("confirmed_at") or 0),
                    "just_added": bool(added)}
    return {"host": matched, "added_at": 0, "added_by": "app", "just_added": bool(added)}


def sse_pack(ev):
    return ("data: " + json.dumps(ev, ensure_ascii=False, default=str) + "\n\n").encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "Fenrir/1.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if (os.environ.get("FENRIR_VERBOSE") or os.environ.get("MIRSAD_VERBOSE")):
            super().log_message(fmt, *args)

    # ------------------------------------------------------------ helpers
    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _text(self, text, code=200, ctype="text/plain; charset=utf-8", extra=None):
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    # ------------------------------------------------------------ access key
    def _access_key(self):
        return (os.environ.get("FENRIR_KEY") or os.environ.get("MIRSAD_KEY") or "").strip()

    def _cookie_key(self):
        ck = self.headers.get("Cookie") or ""
        for part in ck.split(";"):
            if "=" in part:
                n, v = part.split("=", 1)
                if n.strip() in ("fenrir_key", "mirsad_key"):
                    return v.strip()
        return ""

    def _deny(self):
        # نقفل الاتصال بعد الرفض: لو الطلب فيه body مش مقروء، البايتات دي كانت
        # هتتفسّر كطلب جديد على نفس الاتصال (request smuggling). بنقراها ونقفل.
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if 0 < n <= 2_000_000:
                self.rfile.read(n)
        except Exception:
            pass
        self.close_connection = True
        if self.path.startswith("/api/"):
            return self._json({"error": "مفتاح الدخول غلط أو مش موجود."}, 401)
        body = ("<!doctype html><meta charset=utf-8><title>فينرير</title>"
                "<body style=\"background:#0b0f0d;color:#c8f7d4;font-family:sans-serif;"
                "display:flex;align-items:center;justify-content:center;height:100vh;margin:0\">"
                "<div style=\"text-align:center\"><h1>فينرير</h1>"
                "<p>السيرفر ده محمي بمفتاح. افتح اللينك اللي فيه <code>?key=...</code>.</p></div>")
        return self._text(body, 401, "text/html; charset=utf-8")

    def _gate(self, u, q):
        """True = كمّل، False/None = اتقال الرد خلاص."""
        key = self._access_key()
        if not key:
            return True
        given = (self.headers.get("X-Fenrir-Key") or self.headers.get("X-Fenrir-Key") or "").strip()
        if not given:
            a = (self.headers.get("Authorization") or "").strip()
            if a.lower().startswith("bearer "):
                given = a[7:].strip()
        qk = (q.get("key") or [""])[0].strip()
        if not given and qk:
            given = qk
        if not given:
            given = self._cookie_key()
        ok = bool(given) and hmac.compare_digest(given, key)
        if ok and qk and not (self.headers.get("X-Fenrir-Key") or self.headers.get("X-Fenrir-Key") or "").strip():
            rest = {k: v[0] for k, v in q.items() if k != "key"}
            loc = u.path + (("?" + urlencode(rest)) if rest else "")
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Set-Cookie",
                             "fenrir_key=%s; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax" % key)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        if not ok:
            self._deny()
            return False
        return True

    # ------------------------------------------------------------ GET
    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)
        if path.startswith("/r/"):
            # الرابط المشترك بره بوابة المفتاح، ومقفول بمفتاحه هو.
            return self._serve_share(path[3:])
        if self._gate(u, q) is not True:
            return
        try:
            if path == "/" or path == "/index.html":
                return self._serve_static("index.html")
            if path.startswith("/static/"):
                return self._serve_static(path[len("/static/"):])
            if path == "/api/state":
                self._catchup()
                return self._json({
                    "targets": GUARD.list_targets(),
                    "schedules": SCHEDULER.status(),
                    "heartbeat": bool(os.environ.get("FENRIR_TICK_TOKEN") or os.environ.get("MIRSAD_TICK_TOKEN")),
                    "scans": STORE.list_scans(12),
                    "ai": analyst.status(ROOT),
                    "limits": GUARD.limits,
                    "phases": [{"key": k, "label": l} for k, l, _ in engine.PHASES],
                })
            if path == "/api/scans":
                return self._json({"scans": STORE.list_scans(30)})
            if path == "/api/shares":
                scan_id = (q.get("scan_id") or [""])[0]
                rows = STORE.list_shares(scan_id or None)
                for r in rows:
                    now = int(time.time())
                    r["expired"] = bool(r.get("expires_at") and now >= int(r["expires_at"]))
                    r["active"] = (not r.get("revoked")) and (not r["expired"])
                return self._json({"shares": rows})
            if path == "/api/schedules":
                return self._json({"schedules": SCHEDULER.status(),
                                   "heartbeat": bool(os.environ.get("FENRIR_TICK_TOKEN") or os.environ.get("MIRSAD_TICK_TOKEN"))})
            if path.startswith("/api/scans/"):
                rest = path[len("/api/scans/"):]
                if rest.endswith("/stream"):
                    return self._stream(rest[:-len("/stream")])
                if rest.endswith("/report.md"):
                    return self._report(rest[:-len("/report.md")])
                snap = self._scan_snapshot(rest)
                if snap is None:
                    return self._json({"error": "الفحص مش موجود"}, 404)
                return self._json(snap)
            return self._json({"error": "مش موجود"}, 404)
        except guard.GuardError as e:
            return self._json({"error": str(e)}, 400)
        except BrokenPipeError:
            return
        except Exception as e:
            return self._json({"error": "خطأ في السيرفر: %s" % e}, 500)

    def _serve_static(self, rel):
        rel = rel.replace("..", "")
        p = os.path.join(STATIC, rel)
        if not os.path.isfile(p):
            return self._json({"error": "الملف مش موجود"}, 404)
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".ttf": "font/ttf",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
        }.get(os.path.splitext(p)[1], "application/octet-stream")
        with open(p, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store" if ctype.startswith("text/html") else "max-age=600")
        self.end_headers()
        self.wfile.write(body)

    def _scan_snapshot(self, scan_id):
        with SCANS_LOCK:
            sc = SCANS.get(scan_id)
        if sc is not None:
            return sc.snapshot()
        return STORE.get_scan(scan_id)

    # ------------------------------------------------------------ SSE
    def _stream(self, scan_id):
        with SCANS_LOCK:
            sc = SCANS.get(scan_id)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            if sc is None:
                snap = STORE.get_scan(scan_id)
                if snap is None:
                    self.wfile.write(sse_pack({"type": "failed", "error": "الفحص مش موجود"}))
                    return
                self.wfile.write(sse_pack({"type": "snapshot", "scan": snap}))
                return
            idx = 0
            last_beat = time.time()
            while True:
                evs, idx = sc.wait_events(idx, timeout=10.0)
                for ev in evs:
                    self.wfile.write(sse_pack(ev))
                if evs:
                    self.wfile.flush()
                if sc.status != "running" and idx >= len(sc.events):
                    break
                if time.time() - last_beat > 12:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    last_beat = time.time()
        except (BrokenPipeError, ConnectionResetError):
            return

    # ------------------------------------------------------------ report
    def _report(self, scan_id):
        snap = self._scan_snapshot(scan_id)
        if not snap:
            return self._json({"error": "الفحص مش موجود"}, 404)
        md = render_markdown(snap)
        fname = "fenrir-%s.md" % snap["target"].replace(".", "-")
        return self._text(md, ctype="text/markdown; charset=utf-8",
                          extra={"Content-Disposition": 'attachment; filename="%s"' % fname})

    # ------------------------------------------------------------ POST
    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)
        if self._gate(u, q) is not True:
            return
        try:
            if path == "/api/targets":
                b = self._body()
                res = GUARD.add_target(b.get("host", ""), b.get("note", ""))
                return self._json({"ok": True, "target": res})
            if path == "/api/scans":
                return self._start_scan(self._body())
            if path == "/api/tick":
                return self._tick()
            if path == "/api/shares":
                b = self._body()
                scan_id = (b.get("scan_id") or "").strip()
                if not scan_id or not STORE.get_scan(scan_id):
                    return self._json({"error": "الفحص مش موجود"}, 404)
                ttl = int(b.get("ttl_hours") or 168)
                if ttl < 0:
                    ttl = 0
                row = STORE.create_share(scan_id, ttl)
                return self._json({"ok": True, "share": row,
                                   "url_path": "/r/" + row["token"]})
            if path == "/api/schedules":
                b = self._body()
                target = (b.get("target") or "").strip()
                if not target:
                    return self._json({"error": "اكتب الهدف"}, 400)
                interval = int(b.get("interval_minutes") or 1440)
                if interval < 15:
                    return self._json({"error": "أقل مدة بين الفحوصات 15 دقيقة."}, 400)
                auth = GUARD.authorize(target)
                row = STORE.set_schedule(auth["host"], interval,
                                         b.get("profile") or "full",
                                         bool(b.get("enabled", True)))
                return self._json({"ok": True, "schedule": row})
            if path.startswith("/api/scans/"):
                rest = path[len("/api/scans/"):]
                if rest.endswith("/stop"):
                    with SCANS_LOCK:
                        sc = SCANS.get(rest[:-len("/stop")])
                    if not sc:
                        return self._json({"error": "الفحص مش موجود"}, 404)
                    sc.stop()
                    return self._json({"ok": True})
                if rest.endswith("/ask"):
                    return self._ask(rest[:-len("/ask")], self._body())
            return self._json({"error": "مش موجود"}, 404)
        except guard.GuardError as e:
            return self._json({"error": str(e)}, 400)
        except Exception as e:
            return self._json({"error": "خطأ في السيرفر: %s" % e}, 500)

    def do_DELETE(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if self._gate(u, q) is not True:
            return
        try:
            if u.path == "/api/targets":
                q = parse_qs(u.query)
                GUARD.remove_target((q.get("host") or [""])[0])
                return self._json({"ok": True})
            if u.path == "/api/shares":
                q = parse_qs(u.query)
                token = (q.get("token") or [""])[0]
                if not token:
                    return self._json({"error": "مفيش توكن"}, 400)
                ok = STORE.revoke_share(token)
                return self._json({"ok": ok})
            if u.path == "/api/schedules":
                q = parse_qs(u.query)
                target = (q.get("target") or [""])[0]
                if not target:
                    return self._json({"error": "اكتب الهدف"}, 400)
                STORE.delete_schedule(guard.normalize_host(target))
                return self._json({"ok": True})
            return self._json({"error": "مش موجود"}, 404)
        except guard.GuardError as e:
            return self._json({"error": str(e)}, 400)

    # ------------------------------------------------------------ actions
    def _start_scan(self, body):
        target = (body.get("target") or "").strip()
        profile = body.get("profile") or "full"
        spec = self._auth_spec(body.get("auth") or {})
        kind = (body.get("kind") or "domain").strip()
        tspec = dict(body.get("spec") or {})
        for k in ("path", "repo", "base", "host", "ports", "endpoints", "token_a", "token_b"):
            if body.get(k) is not None:
                tspec.setdefault(k, body.get(k))
        if body.get("file_b64"):
            import base64 as _b64, tempfile as _tf
            raw = _b64.b64decode(body["file_b64"])
            suffix = ".apk" if kind == "apk" else ".zip"
            fd, tmp = _tf.mkstemp(prefix="fenrir-up-", suffix=suffix)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
            tspec["path"] = tmp
            target = body.get("filename") or ("upload" + suffix)
        sc = launch_scan(target, profile,
                         confirmed=bool(body.get("confirm_authorised")),
                         note=body.get("note") or "",
                         auth_spec=spec, kind=kind, spec=tspec)
        return self._json({"ok": True, "id": sc.id, "target": sc.target})

    def _serve_share(self, token):
        """Read-only report behind a share token. Masked on the way out, always."""
        wants_json = token.endswith(".json")
        if wants_json:
            token = token[:-5]
        token = (token or "").strip()
        if not token or len(token) > 100:
            return self._text(share.render_gone("الرابط مش مظبوط."), 404,
                              "text/html; charset=utf-8")
        row = STORE.get_share(token)
        if not row or row.get("revoked"):
            return self._text(share.render_gone("الرابط ده ملغي أو مش موجود."), 404,
                              "text/html; charset=utf-8")
        if row.get("expired"):
            return self._text(share.render_gone("الرابط ده انتهت مدته."), 410,
                              "text/html; charset=utf-8")
        snap = STORE.get_scan(row["scan_id"])
        if not snap:
            return self._text(share.render_gone("الفحص المرتبط بالرابط مش موجود."), 404,
                              "text/html; charset=utf-8")

        # the one and only masking step: nothing below this line sees raw values
        safe = mask_snapshot(snap)
        STORE.bump_share_view(token)
        extra = {"X-Robots-Tag": "noindex, nofollow",
                 "Referrer-Policy": "no-referrer",
                 "Cache-Control": "no-store"}
        if wants_json:
            body = json.dumps(safe, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            return
        return self._text(share.render(safe, token), 200, "text/html; charset=utf-8",
                          extra=extra)

    def _catchup(self):
        """First visit after a sleep runs whatever came due while we were down."""
        try:
            if not STORE.due_schedules():
                return
        except Exception:
            return
        threading.Thread(target=SCHEDULER.tick, args=("catchup",), daemon=True).start()

    def _tick(self):
        """External heartbeat. Needs its own token, and is off when none is set."""
        token = (os.environ.get("FENRIR_TICK_TOKEN") or os.environ.get("MIRSAD_TICK_TOKEN") or "").strip()
        if not token:
            return self._json({"error": "النبضة مش مفعّلة على السيرفر ده."}, 404)
        given = (self.headers.get("X-Fenrir-Tick") or self.headers.get("X-Fenrir-Tick") or "").strip()
        if not given:
            given = (parse_qs(urlparse(self.path).query).get("tick") or [""])[0]
        if not given or not hmac.compare_digest(given, token):
            return self._json({"error": "مفتاح النبضة غلط."}, 401)
        res = SCHEDULER.tick("heartbeat")
        return self._json({"ok": True, **res})

    @staticmethod
    def _auth_spec(raw):
        """بيانات الدخول بتتحول لكائن في الذاكرة بس. مفيش تخزين ومفيش لوج."""
        if not isinstance(raw, dict):
            return None
        mode = str(raw.get("mode") or "none").strip().lower()
        if mode not in ("cookie", "form"):
            return None
        if mode == "cookie" and not str(raw.get("cookie") or "").strip():
            return None
        if mode == "form" and not (raw.get("username") and raw.get("password")):
            return None
        return AuthSpec(
            mode=mode,
            cookie=str(raw.get("cookie") or ""),
            login_url=str(raw.get("login_url") or ""),
            username=str(raw.get("username") or ""),
            password=str(raw.get("password") or ""),
            user_field=str(raw.get("user_field") or ""),
            pass_field=str(raw.get("pass_field") or ""),
            success_marker=str(raw.get("success_marker") or ""),
        )

    def _ask(self, scan_id, body):
        snap = self._scan_snapshot(scan_id)
        if not snap:
            return self._json({"error": "الفحص مش موجود"}, 404)
        q = (body.get("question") or "").strip()
        if not q:
            return self._json({"error": "اكتب سؤالك"}, 400)
        res = analyst.ask(ROOT, snap["target"], snap.get("findings", []),
                          snap.get("score") or 0, q)
        return self._json(res)


def _target_line(snap):
    meta = snap.get("meta") or {}
    rec = meta.get("target_record") or {}
    if not rec:
        return snap.get("target") or "—"
    when = (time.strftime("%Y-%m-%d %H:%M", time.localtime(rec["added_at"]))
            if rec.get("added_at") else "—")
    who = "من شاشة فينرير" if (rec.get("added_by") or "app") == "app" else rec.get("added_by")
    line = "%s · في القايمة من %s · %s" % (snap.get("target"), when, who)
    if rec.get("just_added"):
        line += " · اتضاف مع الفحص ده بعد تأكيد المالك"
    if meta.get("confirmed_authorised"):
        line += " · التأكيد مسجّل"
    return line


def _diff_markdown(diff):
    if not diff:
        return "أول فحص للهدف ده — مفيش فحص سابق للمقارنة بيه."
    lines = []
    if not diff.get("previous_scan"):
        return "أول فحص محفوظ للهدف ده — مفيش فحص سابق للمقارنة بيه."
    lines.append("مقارنة بالفحص %s." % (diff.get("previous_scan") or "")[:8])
    lines.append("")
    lines.append("- جديد: **%d** · اتصلح: **%d** · اتغير مستواه: **%d**" % (
        diff.get("new_count", 0), diff.get("fixed_count", 0), diff.get("changed_count", 0)))
    for f in diff.get("new") or []:
        lines.append("  - جديد [%s] %s" % (f.get("severity"), f.get("title")))
    for f in diff.get("fixed") or []:
        lines.append("  - اتصلح [%s] %s" % (f.get("severity"), f.get("title")))
    for f in diff.get("changed") or []:
        lines.append("  - اتحول من %s لـ %s: %s" % (f.get("from"), f.get("to"), f.get("title")))
    return "\n".join(lines)


def render_markdown(snap):
    c = snap.get("counts") or {}
    lines = [
        "# تقرير فينرير — %s" % snap["target"],
        "",
        "- التقييم: **%s / 100**" % snap.get("score"),
        "- التاريخ: %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(snap.get("started_at") or time.time())),
        "- الهدف: %s" % _target_line(snap),
        "- النتايج: حرجة %s · عالية %s · متوسطة %s · منخفضة %s" % (
            c.get("critical", 0), c.get("high", 0), c.get("medium", 0), c.get("low", 0)),
        "",
        "## ملخّص المحلل",
        "",
        snap.get("summary") or "—",
        "",
        "## اللي اتغير من آخر فحص",
        "",
        _diff_markdown((snap.get("meta") or {}).get("diff")),
        "",
        "## النتايج",
        "",
    ]
    for f in snap.get("findings", []):
        lines += [
            "### %s — %s" % (rules.SEV_AR.get(f["severity"], f["severity"]), f["title"]),
            "",
            "- **إيه هي:** %s" % f["what"],
            "- **ليه مهمة:** %s" % f["why"],
            "- **التصليح:** %s" % f["fix"],
        ]
        if f.get("snippet"):
            lines += ["", "```", f["snippet"], "```"]
        lines += [
            "",
            "- **الدليل:** `%s`" % (f.get("evidence") or ""),
            "",
        ]
    lines += ["---", "", "الفحص ده بيفحص الظاهر من بره بس، ومش بديل عن مراجعة كود.", ""]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="فينرير — فاحص موقعك")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    args = ap.parse_args()
    os.makedirs(DATA, exist_ok=True)
    SCHEDULER.start()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.daemon_threads = True
    print("فينرير شغال على http://%s:%d" % (args.host, args.port))
    print("الأهداف المسموحة: %s" % (", ".join(t["host"] for t in GUARD.list_targets()) or "مفيش — ضيف من الصفحة"))
    st = analyst.status(ROOT)
    print("المحلل: %s" % ("Gemini (%s)" % st["model"] if st["ai"] else "قواعد محلية (مفيش مفتاح Gemini)"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nوقفنا.")


if __name__ == "__main__":
    main()
