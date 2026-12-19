"""Bounded, same-host-only HTTP client used by every stage-2 check.

Why not requests/urllib: we need exact control over redirects (never leave the
scanned host), a hard byte cap, a hard request budget, and a deadline. Anything
that tries to go over budget raises BudgetExhausted so a check cannot run away.
"""

from __future__ import annotations

import gzip
import http.client
import random
import socket
import ssl
import string
import time
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from .model import Scope


class BudgetExhausted(Exception):
    """Request budget or deadline hit. Checks must stop cleanly when they see this."""


class OutOfScope(Exception):
    """The URL would leave the authorized host. Never retried, never followed."""


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    body: bytes
    url: str
    elapsed: float
    redirect_chain: List[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def snippet(self, n: int = 240) -> str:
        t = " ".join(self.text.split())
        return t[:n]


def normalize_host(host: str) -> str:
    h = (host or "").strip().lower()
    if "//" in h:
        h = urlsplit(h).hostname or ""
    h = h.split("@")[-1].split(":")[0].strip(".")
    return h


class Client:
    """One client per scan. Counts every request against the scope budget."""

    def __init__(self, scope: Scope, on_request=None, cookies=None):
        self.scope = scope
        self.on_request = on_request
        self.cookies: Dict[str, str] = dict(cookies or {})
        self.log: List[str] = []
        self._ssl_ctx = ssl.create_default_context()
        # We never send credentials and never accept a redirect off-host, so a
        # permissive cipher set is acceptable here; the TLS check reports on it.

    # ---------- budget ----------
    def _charge(self) -> None:
        if self.scope.stopped():
            raise BudgetExhausted("scan stopped by owner")
        if self.scope.expired():
            raise BudgetExhausted("scan deadline reached")
        if self.scope.remaining_requests() <= 0:
            raise BudgetExhausted("request budget exhausted")
        self.scope.requests_made += 1

    def _assert_in_scope(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise OutOfScope(url)
        host = normalize_host(parts.hostname or "")
        if host != self.scope.host:
            raise OutOfScope(url)
        if not self.scope.may_scan(host):
            self.scope.requests_blocked += 1
            raise OutOfScope(url)
        return host

    # ---------- core ----------
    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        follow_redirects: int = 3,
        read_body: bool = True,
    ) -> Response:
        chain: List[str] = []
        current = url
        for hop in range(follow_redirects + 1):
            resp = self._once(method, current, headers, body, read_body)
            resp.redirect_chain = chain[:]
            if resp.status in (301, 302, 303, 307, 308) and hop < follow_redirects:
                loc = resp.header("location")
                if not loc:
                    return resp
                nxt = urljoin(current, loc)
                # Never follow off the scanned host, and never re-ask the guard
                # with a host we were not given.
                if normalize_host(urlsplit(nxt).hostname or "") != self.scope.host:
                    return resp
                chain.append(nxt)
                # a browser turns a redirected POST into a GET; do the same, or
                # the login form gets posted twice and the second one 404s
                if resp.status in (301, 302, 303) and method != "GET":
                    method = "GET"
                    body = None
                current = nxt
                continue
            return resp
        return resp

    def _once(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]],
        body: Optional[bytes],
        read_body: bool,
    ) -> Response:
        host = self._assert_in_scope(url)
        self._charge()
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query

        hdrs = {
            "Host": parts.netloc,
            "User-Agent": self.scope.user_agent,
            "Accept": "text/html,application/json,text/plain,*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if headers:
            hdrs.update(headers)
        if self.cookies and "Cookie" not in hdrs:
            hdrs["Cookie"] = "; ".join("%s=%s" % (k, v) for k, v in self.cookies.items())

        t0 = time.time()
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(
                host, port, timeout=self.scope.per_request_timeout, context=self._ssl_ctx
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.scope.per_request_timeout)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            raw = conn.getresponse()
            hdrs_out = {k.lower(): v for k, v in raw.getheaders()}
            self._absorb_cookies([v for k, v in raw.getheaders()
                                  if k.lower() == "set-cookie"])
            data = b""
            if read_body and method != "HEAD":
                data = raw.read(self.scope.max_body + 1)[: self.scope.max_body]
                enc = hdrs_out.get("content-encoding", "").lower()
                try:
                    if "gzip" in enc:
                        data = gzip.decompress(data)
                    elif "deflate" in enc:
                        data = zlib.decompress(data)
                except Exception:
                    pass
            status = raw.status
        except (socket.timeout, TimeoutError):
            raise
        finally:
            try:
                conn.close()
            except Exception:
                pass

        elapsed = time.time() - t0
        line = f"{method} {url} -> {status} ({elapsed:.2f}s)"
        self.log.append(line)
        if self.on_request:
            try:
                self.on_request(line)
            except Exception:
                pass
        return Response(status=status, headers=hdrs_out, body=data, url=url, elapsed=elapsed)

    # ---------- helpers ----------
    def _absorb_cookies(self, set_cookies: List[str]) -> None:
        """Keep the session the site hands back. Values are never logged."""
        for raw in set_cookies:
            head = raw.split(";", 1)[0]
            if "=" not in head:
                continue
            name, value = head.split("=", 1)
            name, value = name.strip(), value.strip()
            if not name:
                continue
            if value in ("", "deleted"):
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value

    def clone_without_cookies(self) -> "Client":
        """Same scope and budget, no session - used to prove a page needs the login."""
        c = Client(self.scope, on_request=self.on_request)
        return c

    def get(self, path_or_url: str, **kw) -> Response:
        url = self._absolute(path_or_url)
        return self.request("GET", url, **kw)

    def head(self, path_or_url: str, **kw) -> Response:
        url = self._absolute(path_or_url)
        return self.request("HEAD", url, **kw)

    def _absolute(self, path_or_url: str) -> str:
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            return path_or_url
        base = self.scope.base_url.rstrip("/")
        if not path_or_url.startswith("/"):
            path_or_url = "/" + path_or_url
        return base + path_or_url

    def random_path(self) -> str:
        """A path that certainly does not exist, for soft-404 baselining."""
        rnd = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(14))
        return f"/fenrir-{rnd}.txt"
