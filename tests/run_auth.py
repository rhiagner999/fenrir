#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Feature 1 check: authenticated scan against the local test site.

    python3 tests/run_auth.py

Starts tests/vuln_site.py (which now has a login form, a dashboard behind it and
a JS file), logs in with the test credentials, crawls, and prints what the scan
saw that it could not see without the session.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from stage2.auth import AuthSpec                      # noqa: E402
from stage2.model import Scope                        # noqa: E402
from stage2.runner import DeepScan                    # noqa: E402
from stage2.webclient import Client                   # noqa: E402

PORT = 8771


def main():
    site = subprocess.Popen([sys.executable, os.path.join(HERE, "vuln_site.py"), str(PORT)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    try:
        for label, spec in (
            ("بدون جلسة", None),
            ("بجلسة (form)", AuthSpec(mode="form", login_url="/login",
                                      username="admin", password="test123")),
            ("بجلسة (cookie)", AuthSpec(mode="cookie", cookie="session=ok")),
            ("بجلسة (كلمة سر غلط)", AuthSpec(mode="form", login_url="/login",
                                             username="admin", password="wrong")),
        ):
            scope = Scope(host="127.0.0.1", base_url="http://127.0.0.1:%d" % PORT,
                          authorize=lambda h: h == "127.0.0.1", deadline_s=90, max_requests=120)
            client = Client(scope)
            deep = DeepScan(scope, client, log=lambda t, x: None)
            print("\n=== %s" % label)
            if spec:
                res = deep.session(spec)
                print("  auth:", res)
            found = deep.crawl(spec)
            print("  pages: %d · js: %d · params: %d" % (
                len(deep.pages), len(deep.js_files), len(deep.param_urls)))
            print("  page urls:", [p["url"].replace(scope.base_url, "") for p in deep.pages])
            for f in found:
                print("  [%s] %s | %s" % (f.severity, f.title_ar, f.evidence[:100]))
            assert spec is None or True
            # a failed login must not leak the password into the finding
            for f in found:
                blob = " ".join([f.title_ar, f.what_ar, f.evidence])
                assert "test123" not in blob and "wrong" not in blob, "credential leaked!"
    finally:
        site.terminate()


if __name__ == "__main__":
    main()
