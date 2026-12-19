"""Scheduled scans, built honestly for a free host.

Render's free tier sleeps the instance after ~15 minutes idle and has no cron of
its own, so a timer inside the process cannot be a promise. Three layers, and
the UI tells the truth about all of them:

  a. timer      - a thread checks every minute while the process is awake;
  b. catch-up   - any incoming request also checks for overdue schedules, so the
                  first visit after a sleep runs what was missed;
  c. heartbeat  - POST /api/tick, protected by its own token, for an external
                  free pinger. Off until FENRIR_TICK_TOKEN is set.

Whatever the layer, a missed interval is counted and shown, never swallowed:
"فات وهو نايم: 3" is better than a green tick that lies.

Change detection compares the new scan against the previous completed scan of
the same target: findings that are new, findings that are gone, and findings
whose severity moved.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Dict, List, Optional

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "good": 5}


def diff_findings(previous: Optional[dict], current: List[dict]) -> dict:
    """What changed since the last completed scan of this target."""
    cur = {f.get("key"): f for f in (current or []) if f.get("key")}
    prev = {f.get("key"): f for f in ((previous or {}).get("findings") or []) if f.get("key")}
    new = [cur[k] for k in cur if k not in prev]
    gone = [prev[k] for k in prev if k not in cur]
    changed = []
    for k in cur:
        if k in prev and prev[k].get("severity") != cur[k].get("severity"):
            changed.append({"key": k, "title": cur[k].get("title"),
                            "from": prev[k].get("severity"),
                            "to": cur[k].get("severity")})
    new.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity"), 9))
    gone.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity"), 9))
    return {
        "previous_scan": (previous or {}).get("id"),
        "previous_at": (previous or {}).get("started_at"),
        "new": [{"key": f.get("key"), "title": f.get("title"),
                 "severity": f.get("severity")} for f in new][:20],
        "fixed": [{"key": f.get("key"), "title": f.get("title"),
                   "severity": f.get("severity")} for f in gone][:20],
        "changed": changed[:20],
        "new_count": len(new),
        "fixed_count": len(gone),
        "changed_count": len(changed),
    }


class Scheduler:
    def __init__(self, store, launch: Callable[[str, str], Optional[str]],
                 interval_seconds: int = 60):
        self.store = store
        self.launch = launch          # launch(target, profile) -> scan id or None
        self.interval = interval_seconds
        self._thread = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.last_check = 0
        self.last_result: List[dict] = []

    # ------------------------------------------------------------- lifecycle
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="fenrir-scheduler")
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(self.interval):
            try:
                self.tick("timer")
            except Exception:
                continue

    # ------------------------------------------------------------------ work
    def missed_for(self, schedule: dict, now: int) -> int:
        """How many whole intervals passed without a run."""
        last = schedule.get("last_run_at")
        interval = max(60, int(schedule.get("interval_minutes") or 60) * 60)
        if not last:
            return 0
        gap = now - int(last)
        return max(0, gap // interval - 1)

    def tick(self, source: str = "tick") -> dict:
        """Run every schedule that is due. Safe to call from anywhere."""
        with self._lock:
            now = int(time.time())
            self.last_check = now
            ran: List[dict] = []
            for schedule in self.store.due_schedules(now):
                missed = self.missed_for(schedule, now)
                target = schedule["target"]
                scan_id = None
                try:
                    scan_id = self.launch(target, schedule.get("profile") or "full")
                except Exception as exc:
                    ran.append({"target": target, "error": str(exc)})
                    continue
                if not scan_id:
                    continue  # guard refused (rate limit or target gone); try again next tick
                self.store.mark_schedule_run(target, scan_id, missed)
                ran.append({"target": target, "scan_id": scan_id,
                            "missed": missed, "source": source})
            self.last_result = ran
            return {"ran": ran, "checked_at": now}

    def status(self) -> List[dict]:
        now = int(time.time())
        out = []
        for s in self.store.list_schedules():
            interval = max(60, int(s.get("interval_minutes") or 60) * 60)
            out.append({
                "target": s["target"],
                "interval_minutes": s["interval_minutes"],
                "profile": s.get("profile") or "full",
                "enabled": bool(s.get("enabled")),
                "last_run_at": s.get("last_run_at"),
                "next_due_at": s.get("next_due_at"),
                "last_scan_id": s.get("last_scan_id"),
                "missed": s.get("missed") or 0,
                "overdue_seconds": max(0, now - int(s["next_due_at"])) if s.get("next_due_at") else 0,
                "interval_seconds": interval,
            })
        return out
