#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Feature 2 check: JS analysis (local, behind the login) + subdomains (real).

    python3 tests/run_feature2.py [domain]
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import guard                                          # noqa: E402
from stage2.auth import AuthSpec                      # noqa: E402
from stage2.model import Scope                        # noqa: E402
from stage2.runner import DeepScan                    # noqa: E402
from stage2.webclient import Client                   # noqa: E402

PORT = 8772


def js_part():
    site = subprocess.Popen([sys.executable, os.path.join(HERE, "vuln_site.py"), str(PORT)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    try:
        scope = Scope(host="127.0.0.1", base_url="http://127.0.0.1:%d" % PORT,
                      authorize=lambda h: h == "127.0.0.1", deadline_s=90, max_requests=120)
        client = Client(scope)
        deep = DeepScan(scope, client, log=lambda t, x: print("  [%s] %s" % (t, x)))
        deep.session(AuthSpec(mode="form", login_url="/login",
                              username="admin", password="test123"))
        deep.crawl()
        print("  js files found:", deep.js_files)
        found = deep.javascript()
        print("\n== JS findings: %d" % len(found))
        for f in found:
            print("  [%s] %s\n     %s" % (f.severity, f.title_ar, f.evidence[:140]))
    finally:
        site.terminate()


def sub_part(domain):
    g = guard.Guard(os.path.join(ROOT, "targets.json"))

    def auth(h):
        try:
            g.authorize(h)
            return True
        except Exception:
            return False

    scope = Scope(host=domain, base_url="https://" + domain, authorize=auth,
                  deadline_s=120, max_requests=80)
    client = Client(scope)
    deep = DeepScan(scope, client, log=lambda t, x: print("  [%s] %s" % (t, x)))
    found = deep.subdomains(domain)
    print("\n== subdomain findings: %d" % len(found))
    for f in found:
        print("  [%s] %s\n     %s" % (f.severity, f.title_ar, f.evidence[:200]))


if __name__ == "__main__":
    print("=== JS analysis (local, with session)")
    js_part()
    print("\n=== subdomains (%s)" % (sys.argv[1] if len(sys.argv) > 1 else "rafiq-nursing.com"))
    sub_part(sys.argv[1] if len(sys.argv) > 1 else "rafiq-nursing.com")
