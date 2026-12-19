#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Runs the stage-2 checks against tests/vuln_site.py and prints what fired.

    python3 tests/run_stage2.py            # starts the test site itself

This is the check that each detector actually detects, before anything touches a
real host.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from stage2.model import Scope                      # noqa: E402
from stage2.runner import DeepScan                  # noqa: E402
from stage2.webclient import Client                 # noqa: E402

PORT = 8765


def start_site():
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "vuln_site.py"), str(PORT)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    return proc


def main():
    site = start_site()
    try:
        scope = Scope(host="127.0.0.1", base_url="http://127.0.0.1:%d" % PORT,
                      authorize=lambda h: h == "127.0.0.1",
                      deadline_s=240, max_requests=200)
        client = Client(scope, on_request=lambda line: print("  http", line))
        deep = DeepScan(scope, client, log=lambda tool, text: print("  [%s] %s" % (tool, text)))

        print("== deep web")
        deep.web()
        print("== services")
        deep.services_phase([PORT], "", "")
        print("== cve")
        deep.cve_phase(os.path.expanduser("~/.local/bin/nuclei"),
                       os.path.expanduser("~/nuclei-templates"))
        print("== injection")
        deep.inject_phase(os.path.expanduser("~/.local/bin/sqlmap"))
        print("== proof")
        n = deep.proof_phase()
        print("verified:", n)

        print("\n== findings: %d" % len(deep.findings))
        for f in sorted(deep.findings, key=lambda x: x.severity):
            print("\n[%s] %s  (%s%s)" % (f.severity, f.title_ar, f.check,
                                         " · verified" if f.verified else ""))
            print("  evidence:", (f.evidence or "").replace("\n", " | ")[:220])
    finally:
        site.terminate()


if __name__ == "__main__":
    main()
