#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""End-to-end run of the real engine (all phases incl. stage 2) against one
allowlisted host. Prints the score, the findings, and the Markdown report.

    python3 tests/run_engine.py rafiq-nursing.com
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

os.environ.setdefault("NUCLEI_BIN", "/tmp/mt/nuclei")
os.environ.setdefault("NUCLEI_TEMPLATES", os.path.expanduser("~/nuclei-templates"))
os.environ.setdefault("SQLMAP_BIN", os.path.expanduser("~/.local/bin/sqlmap"))
os.environ.setdefault("MIRSAD_DEEP_SECONDS", "200")

import engine  # noqa: E402
import guard   # noqa: E402
import server  # noqa: E402


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "rafiq-nursing.com"
    g = guard.Guard(os.path.join(ROOT, "targets.json"))
    auth = g.authorize(target)
    sc = engine.Scan(auth["host"], "full")
    sc.authorize = g.authorize
    sc.meta["resolved"] = auth["resolved"]
    sc.meta["matched_target"] = auth["matched"]
    sc.meta["confirmed_authorised"] = True
    sc.meta["target_record"] = {"host": auth["matched"], "added_at": int(time.time()) - 3600,
                                "added_by": "app", "just_added": False}
    t0 = time.time()
    sc.run(ROOT)
    print("\n=== scan done in %.1fs · score %s · %s" % (time.time() - t0, sc.score, sc.counts))
    for f in sc.findings:
        print("[%-8s] %-46s %-8s %s" % (f["severity"], f["title"][:46], f["tool"],
                                        (f.get("evidence") or "")[:90].replace("\n", " ")))
    md = server.render_markdown(sc.snapshot())
    open("/tmp/mirsad-report.md", "w", encoding="utf-8").write(md)
    print("\n=== report written to /tmp/mirsad-report.md (%d bytes)" % len(md))


if __name__ == "__main__":
    main()
