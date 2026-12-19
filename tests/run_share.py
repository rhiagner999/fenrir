#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Feature 5 check: the share link, and the promise that it cannot leak a secret.

    python3 tests/run_share.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

PORT = 8061
SECRETS = ["hunter2-should-not-leak", "AIzaSyD-EXAMPLE-not-a-real-key-000000000",
           "sk_live_do_not_leak", "6f1c9a2b7d4e8f10",
           # the ones that only exist inside nested meta
           "SHARECOOKIE123", "SHARETOKEN456", "SHARENESTED789", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"]


def seed():
    import store
    db = os.path.join(ROOT, "data", "mirsad.db")
    st = store.Store(db)
    findings = [{
        "key": "expose.env", "severity": "critical", "title": "ملف .env مكشوف",
        "what": "ملف متغيرات البيئة متاح للقراءة.", "why": "فيه أسرار الإنتاج.",
        "fix": "امنع الوصول لأي ملف .env.",
        "tool": "checks", "snippet": "# nginx\nlocation ~ /\\.env { deny all; }",
        "evidence": ("GET /.env -> 200\nDB_PASSWORD=hunter2-should-not-leak\n"
                     "SECRET_KEY=6f1c9a2b7d4e8f10\n"
                     "API_KEY=AIzaSyD-EXAMPLE-not-a-real-key-000000000\n"
                     "STRIPE=sk_live_do_not_leak"),
    }, {
        "key": "web.headers.csp", "severity": "high", "title": "ترويسة CSP مش موجودة",
        "what": "الرد من غير CSP.", "why": "أي سكربت محقون بيشتغل بكل الصلاحيات.",
        "fix": "ابدأ بسياسة مرنة.", "tool": "checks", "snippet": "add_header Content-Security-Policy \"default-src 'self'\"",
        "evidence": "https://rafiq-nursing.com/ → الترويسة غايبة",
    }]
    st.save_scan({"id": "sharetest1", "target": "rafiq-nursing.com",
                  "started_at": int(time.time()) - 300, "finished_at": int(time.time()) - 100,
                  "status": "done", "score": 70,
                  "counts": {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0, "good": 0},
                  "summary": "فيه ملف .env مكشوف.", "summary_source": "rules",
                  "duration": 200,
                  "meta": {
                      # the shapes that used to slip through: a list of dicts, a
                      # dict of dicts, and a header name carrying a session cookie
                      "chain": [{"url": "https://rafiq-nursing.com/",
                                 "headers": {"set-cookie": "sid=SHARECOOKIE123; HttpOnly",
                                             "authorization": "Bearer SHARETOKEN456"}}],
                      "nested": {"deeper": {"list": [{"note": "SHARENESTED789"},
                                                       "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"]}},
                      "services": [{"port": 443, "product": "cloudflare"}],
                  },
                  "findings": findings})
    return "sharetest1"


def get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)


def post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def main():
    scan_id = seed()
    env = dict(os.environ)
    env.pop("MIRSAD_KEY", None)
    srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "server.py"), "--port", str(PORT)],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2.0)
    base = "http://127.0.0.1:%d" % PORT
    ok = True
    try:
        code, out = post(base + "/api/shares", {"scan_id": scan_id, "ttl_hours": 168})
        token = out.get("share", {}).get("token")
        print("create share:", code, "token len", len(token or ""))
        assert code == 200 and token

        code, html_body, headers = get(base + "/r/" + token)
        print("shared html:", code, "bytes", len(html_body),
              "| noindex:", headers.get("X-Robots-Tag"))
        code2, json_body, _ = get(base + "/r/" + token + ".json")
        print("shared json:", code2, "bytes", len(json_body))

        for secret in SECRETS:
            in_html = secret in html_body
            in_json = secret in json_body
            print("  secret %-46s html=%-5s json=%s" % (secret[:46], in_html, in_json))
            ok = ok and not in_html and not in_json
        print("  masked marker present in html:", "***REDACTED***" in html_body)
        print("  masked marker present in json:", "***REDACTED***" in json_body)

        data = json.loads(json_body)
        print("  json target:", data.get("target"), "| score:", data.get("score"))
        print("  json has findings:", len(data.get("findings") or []))

        code, _, _ = get(base + "/api/state")
        print("app still needs the key (no MIRSAD_KEY here, so 200 expected locally):", code)

        req = urllib.request.Request(base + "/api/shares?token=" + token, method="DELETE")
        with urllib.request.urlopen(req, timeout=10) as r:
            print("revoke:", r.status)
        code, body, _ = get(base + "/r/" + token)
        print("after revoke:", code, "(404 expected)")
        ok = ok and code == 404

        code, out = post(base + "/api/shares", {"scan_id": scan_id, "ttl_hours": 0})
        token2 = out["share"]["token"]
        code, body, _ = get(base + "/r/" + token2)
        print("no expiry (ttl 0) still opens:", code)
        ok = ok and code == 200
    finally:
        srv.terminate()

    print("\nRESULT:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
