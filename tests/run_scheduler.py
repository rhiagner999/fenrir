#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Feature 3 check: scheduler, missed-interval counting, diff, and the API.

    python3 tests/run_scheduler.py
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import scheduler as scheduler_mod   # noqa: E402
import store                        # noqa: E402

PORT = 8041


def unit():
    db = "/tmp/sched-test.db"
    if os.path.exists(db):
        os.unlink(db)
    st = store.Store(db)
    st.set_schedule("example.com", 60, "full")
    row = st.get_schedule("example.com")
    print("schedule created: interval=%s next_due=%s" % (row["interval_minutes"], row["next_due_at"]))

    launched = []
    sch = scheduler_mod.Scheduler(st, lambda t, p: (launched.append((t, p)), "scan1")[1])

    print("due now?", len(st.due_schedules()))
    # pretend it last ran 3.5 intervals ago, then force it due
    import sqlite3
    conn = sqlite3.connect(db)
    past = int(time.time()) - int(60 * 60 * 3.5)
    conn.execute("UPDATE schedules SET last_run_at=?, next_due_at=? WHERE target=?",
                 (past, int(time.time()) - 30, "example.com"))
    conn.commit()
    conn.close()
    res = sch.tick("test")
    print("tick:", json.dumps(res, ensure_ascii=False))
    after = st.get_schedule("example.com")
    print("after run: last_scan=%s missed=%s next_due in %ds" % (
        after["last_scan_id"], after["missed"],
        after["next_due_at"] - int(time.time())))
    assert launched and after["last_scan_id"] == "scan1"
    assert after["missed"] >= 2, "missed intervals were not counted"

    # diff between two scans
    prev = {"id": "old", "started_at": 1, "findings": [
        {"key": "a", "title": "قديم", "severity": "high"},
        {"key": "b", "title": "هيتصلح", "severity": "low"}]}
    cur = [{"key": "a", "title": "قديم", "severity": "medium"},
           {"key": "c", "title": "جديد", "severity": "critical"}]
    d = scheduler_mod.diff_findings(prev, cur)
    print("diff:", json.dumps({k: d[k] for k in ("new_count", "fixed_count", "changed_count")},
                              ensure_ascii=False))
    assert d["new_count"] == 1 and d["fixed_count"] == 1 and d["changed_count"] == 1
    print("unit ok")


def http_part():
    env = dict(os.environ)
    env.pop("MIRSAD_KEY", None)
    env.pop("MIRSAD_TICK_TOKEN", None)
    srv = subprocess.Popen([sys.executable, os.path.join(ROOT, "server.py"),
                            "--port", str(PORT)], cwd=ROOT, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2.0)

    def call(path, method="GET", body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), data=data,
                                     method=method,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode() or "{}")

    try:
        print("tick without token:", call("/api/tick", "POST", {}))
        code, out = call("/api/schedules", "POST",
                         {"target": "rafiq-nursing.com", "interval_minutes": 1440})
        print("create schedule:", code, out.get("schedule", {}).get("interval_minutes"))
        code, out = call("/api/schedules")
        print("list:", code, [(s["target"], s["interval_minutes"], s["missed"]) for s in out["schedules"]])
        print("heartbeat flag:", out.get("heartbeat"))
        code, out = call("/api/schedules?target=rafiq-nursing.com", "DELETE")
        print("delete:", code, out)
        code, out = call("/api/schedules")
        print("list after delete:", code, len(out["schedules"]))
    finally:
        srv.terminate()


if __name__ == "__main__":
    unit()
    print()
    http_part()
