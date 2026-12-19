"""Ready-to-paste fix snippets.

Every finding gets a block he can copy into the actual place that fixes it. The
snippet is chosen from what the finding is, not from a generic template: a
missing CSP on Cloudflare is a different edit from a missing CSP on nginx, so
the Cloudflare one is offered first for a site that sits behind Cloudflare, and
the server configs are given as the alternative.

The snippets are data, not instructions to run: nothing here touches a server.
"""

from __future__ import annotations

from typing import Dict, Optional

NGINX_HEADERS = """# nginx — أضف جوه بلوك server
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;"""

CF_HEADERS = """# Cloudflare > Rules > Transform Rule (Response Header)
# أو: SSL/TLS > Edge Certificates > Always Use HTTPS = ON
# Header: Content-Security-Policy
# Value : default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"""

APACHE_HEADERS = """# Apache — .htaccess أو VirtualHost
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin\""""

NEXT_HEADERS = """// next.config.js — headers() لكل المسارات
async headers() {
  return [{
    source: '/(.*)',
    headers: [
      { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
      { key: 'Content-Security-Policy', value: "default-src 'self'; object-src 'none'" },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
    ],
  }];
}"""

BLOCK_HIDDEN = """# nginx — امنع الملفات والمجلدات الحساسة
location ~ /\\.(git|env|svn|hg) { deny all; return 404; }
location ~* \\.(sql|bak|zip|tar|gz|log|sqlite|old|swp)$ { deny all; return 404; }
location ~ /(backup|dump|storage/logs)/ { deny all; return 404; }"""

BLOCK_HIDDEN_APACHE = """# Apache
<FilesMatch "(^\\.env|^\\.git|\\.sql$|\\.bak$|\\.zip$|\\.log$)">
  Require all denied
</FilesMatch>"""

REDIRECT_HTTPS = """# nginx — حوّل كل HTTP لـ HTTPS
server {
  listen 80;
  server_name example.com www.example.com;
  return 301 https://$host$request_uri;
}"""

PARAM_SQL = """// قبل: استعلام بالمزج
db.query("SELECT * FROM items WHERE id = " + req.query.id)

// بعد: استعلام مُعامل
db.query("SELECT * FROM items WHERE id = ?", [req.query.id])"""

PY_SQL = """# Python — قبل
cur.execute("SELECT * FROM items WHERE id = %s" % user_id)
# بعد
cur.execute("SELECT * FROM items WHERE id = %s", (user_id,))"""

FIREWALL = """# اقفل البورت من الفايروول (مثال ufw)
ufw deny 6379/tcp
ufw deny 3306/tcp
# وخلي الخدمة تسمع على localhost بس:
# redis.conf:  bind 127.0.0.1 ::1
# my.cnf:      bind-address = 127.0.0.1"""

COOKIES = """// كوكي الجلسة الصح
res.cookie('session', value, {
  httpOnly: true, secure: true, sameSite: 'lax', maxAge: 3600_000
});"""

CORS = """// قبل
app.use(cors({ origin: true, credentials: true }))
// بعد
app.use(cors({ origin: ['https://your-site.com'], credentials: true }))"""


def for_finding(f: Dict) -> Optional[str]:
    """Pick the snippet that matches this finding. Nothing to fix, nothing to paste."""
    if (f.get("severity") or "").lower() in ("good",):
        return None
    key = (f.get("key") or "").lower()
    title = (f.get("title") or "")
    text = key + " " + title

    if key.startswith("cve."):
        return ("# ثغرة معروفة: التحديث هو التصليح\n"
                "# راجع إصدار الحزمة/الخدمة المذكورة في التمبليت وحدّثها،\n"
                "# وبعدها أعد الفحص للتأكد إن التمبليت مابقاش يطابق.")
    if key.startswith("inject."):
        return PARAM_SQL + "\n\n" + PY_SQL
    if key.startswith("webx.") and ("cors" in text.lower()):
        return CORS
    if "كوكيز" in title or key.startswith("web.cookies"):
        return COOKIES
    if "csp" in title.lower() or "content-security" in title.lower():
        return CF_HEADERS + "\n\n" + NGINX_HEADERS
    if "hsts" in title.lower() or "strict-transport" in title.lower():
        return CF_HEADERS
    if "http" in title.lower() and "https" in title.lower():
        return REDIRECT_HTTPS
    if "ترويسة" in title:
        return NGINX_HEADERS + "\n\n" + APACHE_HEADERS + "\n\n" + NEXT_HEADERS
    if key.startswith("expose.") or key.startswith("web.paths"):
        return BLOCK_HIDDEN + "\n\n" + BLOCK_HIDDEN_APACHE
    if key.startswith("svc.") or key.startswith("port."):
        return FIREWALL
    if key.startswith("sub."):
        return ("# اقفل النطاق الفرعي اللي مش مستخدم\n"
                "# DNS: امسح الـ A/AAAA record من مزود الدومين\n"
                "# أو: Cloudflare > DNS > سجّل النطاق كـ Proxied + Access")
    return None
