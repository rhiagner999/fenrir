#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A deliberately broken local site, used only to test the stage-2 checks.

Nothing here is deployed anywhere. It exists so each check can be proven to fire
on a real response instead of on a fixture string.

    python3 tests/vuln_site.py 8765
"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROWS = [{"id": 1, "name": "apple"}, {"id": 2, "name": "banana"}]

INDEX = """<!doctype html><html><head><title>Test shop</title></head><body>
<h1>Test shop</h1>
<ul><li><a href="/item?id=1">item 1</a></li>
<li><a href="/item?id=2">item 2</a></li>
<li><a href="/search?q=apple">search</a></li></ul>
</body></html>"""

ENV = """# production
DB_HOST=127.0.0.1
DB_USER=shopuser
DB_PASSWORD=hunter2-should-not-leak
SECRET_KEY=6f1c9a2b7d4e8f10
STRIPE_SECRET_KEY=sk_live_do_not_leak
"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = https://github.com/example/shop.git
"""

BACKUP_SQL = """-- MySQL dump
CREATE TABLE users (id int primary key, email varchar(120));
INSERT INTO users VALUES (1,'a@example.com'),(2,'b@example.com');
"""


class H(BaseHTTPRequestHandler):
    server_version = "TestShop/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/":
            return self._send(200, INDEX)
        if path == "/.env":
            return self._send(200, ENV, "text/plain")
        if path == "/.git/config":
            return self._send(200, GIT_CONFIG, "text/plain")
        if path == "/backup.sql":
            return self._send(200, BACKUP_SQL, "text/plain")
        if path == "/phpinfo.php":
            return self._send(200, "<html><body>PHP Version 8.1.2</body></html>")
        if path == "/item":
            return self._item(query)
        if path == "/search":
            q = query.split("=", 1)[-1]
            return self._send(200, "<html><body>results for %s</body></html>" % q)
        return self._send(404, "<html><body>not found</body></html>")

    def _item(self, query):
        import re
        from urllib.parse import unquote_plus
        raw = query.split("=", 1)[-1]
        value = unquote_plus(raw).strip()
        # A fake query engine with a fake hole. It answers like a real one:
        # a different row per id, an SQL error on a quote, and a boolean
        # condition that really changes the row count.
        cond = re.search(r"AND\s+'?(\w+)'?\s*(?:=|LIKE)\s*'?(\w+)'?", value, re.I)
        if cond:
            same = cond.group(1).lower() == cond.group(2).lower()
            first = re.match(r"(\d+)", value)
            if not same:
                return self._send(200, "<html><body>0 rows</body></html>")
            if first:
                return self._send(200, "<html><body>1 row: id=%s name=item%s</body></html>"
                                  % (first.group(1), first.group(1)))
            return self._send(200, "<html><body>2 rows</body></html>")
        if "'" in value or '"' in value:
            return self._send(500, "You have an error in your SQL syntax near '%s'" % value[:40])
        if value.isdigit():
            return self._send(200, "<html><body>1 row: id=%s name=item%s</body></html>"
                              % (value, value))
        return self._send(200, "<html><body>0 rows</body></html>")


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.daemon_threads = True
    print("test site on http://127.0.0.1:%d" % port, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
