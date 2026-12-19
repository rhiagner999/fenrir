# -*- coding: utf-8 -*-
"""تخزين الفحوصات القديمة في SQLite (من غير أي مكتبة خارجية)."""
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  finished_at INTEGER,
  status TEXT NOT NULL,
  score INTEGER,
  counts TEXT,
  summary TEXT,
  summary_source TEXT,
  duration REAL,
  meta TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id TEXT NOT NULL,
  key TEXT,
  severity TEXT,
  title TEXT,
  what TEXT,
  why TEXT,
  fix TEXT,
  tool TEXT,
  evidence TEXT,
  snippet TEXT
);
CREATE TABLE IF NOT EXISTS schedules (
  target TEXT PRIMARY KEY,
  interval_minutes INTEGER NOT NULL,
  profile TEXT NOT NULL DEFAULT 'full',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_run_at INTEGER,
  next_due_at INTEGER,
  last_scan_id TEXT,
  missed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE TABLE IF NOT EXISTS shares (
  token TEXT PRIMARY KEY,
  scan_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  revoked INTEGER NOT NULL DEFAULT 0,
  views INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_shares_scan ON shares(scan_id);
"""


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        with self._conn() as c:
            c.executescript(SCHEMA)
            cols = [r[1] for r in c.execute("PRAGMA table_info(findings)").fetchall()]
            if "snippet" not in cols:
                c.execute("ALTER TABLE findings ADD COLUMN snippet TEXT")

    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def save_scan(self, scan):
        with self.lock, self._conn() as c:
            c.execute(
                """INSERT INTO scans (id,target,started_at,finished_at,status,score,counts,
                       summary,summary_source,duration,meta)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                     finished_at=excluded.finished_at, status=excluded.status,
                     score=excluded.score, counts=excluded.counts,
                     summary=excluded.summary, summary_source=excluded.summary_source,
                     duration=excluded.duration, meta=excluded.meta""",
                (scan["id"], scan["target"], int(scan["started_at"]),
                 int(scan.get("finished_at") or 0) or None, scan["status"],
                 scan.get("score"), json.dumps(scan.get("counts") or {}, ensure_ascii=False),
                 scan.get("summary"), scan.get("summary_source"),
                 scan.get("duration"), json.dumps(scan.get("meta") or {}, ensure_ascii=False, default=str)),
            )
            c.execute("DELETE FROM findings WHERE scan_id=?", (scan["id"],))
            for f in scan.get("findings", []):
                c.execute(
                    """INSERT INTO findings (scan_id,key,severity,title,what,why,fix,tool,evidence,snippet)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (scan["id"], f.get("key"), f.get("severity"), f.get("title"),
                     f.get("what"), f.get("why"), f.get("fix"), f.get("tool"),
                     f.get("evidence"), f.get("snippet")),
                )

    # --------------------------------------------------------------- shares
    def create_share(self, scan_id, ttl_hours=168):
        import secrets as _secrets
        token = _secrets.token_urlsafe(24)
        now = int(time.time())
        expires = now + int(ttl_hours) * 3600 if ttl_hours else None
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO shares (token, scan_id, created_at, expires_at) VALUES (?,?,?,?)",
                      (token, scan_id, now, expires))
        return {"token": token, "scan_id": scan_id, "created_at": now, "expires_at": expires}

    def get_share(self, token):
        with self._conn() as c:
            row = c.execute("SELECT * FROM shares WHERE token=?", (token,)).fetchone()
        if not row:
            return None
        d = dict(row)
        now = int(time.time())
        d["expired"] = bool(d.get("expires_at") and now >= int(d["expires_at"]))
        d["active"] = (not d.get("revoked")) and (not d["expired"])
        return d

    def list_shares(self, scan_id=None):
        with self._conn() as c:
            if scan_id:
                rows = c.execute("SELECT * FROM shares WHERE scan_id=? ORDER BY created_at DESC",
                                 (scan_id,)).fetchall()
            else:
                rows = c.execute("SELECT * FROM shares ORDER BY created_at DESC LIMIT 50").fetchall()
        return [dict(r) for r in rows]

    def revoke_share(self, token):
        with self.lock, self._conn() as c:
            cur = c.execute("UPDATE shares SET revoked=1 WHERE token=?", (token,))
        return cur.rowcount > 0

    def bump_share_view(self, token):
        with self.lock, self._conn() as c:
            c.execute("UPDATE shares SET views=views+1 WHERE token=?", (token,))

    # ------------------------------------------------------------ schedules
    def list_schedules(self):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM schedules ORDER BY created_at").fetchall()
        return [dict(r) for r in rows]

    def set_schedule(self, target, interval_minutes, profile="full", enabled=True):
        now = int(time.time())
        with self.lock, self._conn() as c:
            row = c.execute("SELECT * FROM schedules WHERE target=?", (target,)).fetchone()
            if row:
                c.execute(
                    """UPDATE schedules SET interval_minutes=?, profile=?, enabled=?,
                           next_due_at=? WHERE target=?""",
                    (int(interval_minutes), profile, 1 if enabled else 0,
                     now + int(interval_minutes) * 60, target))
            else:
                c.execute(
                    """INSERT INTO schedules (target, interval_minutes, profile, enabled,
                           created_at, next_due_at) VALUES (?,?,?,?,?,?)""",
                    (target, int(interval_minutes), profile, 1 if enabled else 0, now,
                     now + int(interval_minutes) * 60))
        return self.get_schedule(target)

    def get_schedule(self, target):
        with self._conn() as c:
            row = c.execute("SELECT * FROM schedules WHERE target=?", (target,)).fetchone()
        return dict(row) if row else None

    def delete_schedule(self, target):
        with self.lock, self._conn() as c:
            c.execute("DELETE FROM schedules WHERE target=?", (target,))

    def due_schedules(self, now=None):
        now = now or int(time.time())
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM schedules WHERE enabled=1 AND next_due_at IS NOT NULL "
                "AND next_due_at<=? ORDER BY next_due_at", (now,)).fetchall()
        return [dict(r) for r in rows]

    def mark_schedule_run(self, target, scan_id, missed=0):
        now = int(time.time())
        with self.lock, self._conn() as c:
            row = c.execute("SELECT * FROM schedules WHERE target=?", (target,)).fetchone()
            if not row:
                return
            c.execute(
                """UPDATE schedules SET last_run_at=?, last_scan_id=?,
                       next_due_at=?, missed=missed+? WHERE target=?""",
                (now, scan_id, now + int(row["interval_minutes"]) * 60, int(missed), target))

    def previous_scan(self, target, exclude_id):
        with self._conn() as c:
            row = c.execute(
                """SELECT id, started_at FROM scans WHERE target=? AND status='done'
                       AND id<>? ORDER BY started_at DESC LIMIT 1""",
                (target, exclude_id)).fetchone()
            if not row:
                return None
            findings = [dict(x) for x in c.execute(
                "SELECT key,severity,title,what,why,fix,tool,evidence FROM findings "
                "WHERE scan_id=? ORDER BY id", (row["id"],)).fetchall()]
        return {"id": row["id"], "started_at": row["started_at"], "findings": findings}

    def list_scans(self, limit=20):
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["counts"] = json.loads(d.get("counts") or "{}")
            out.append(d)
        return out

    def get_scan(self, scan_id):
        with self._conn() as c:
            r = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
            if not r:
                return None
            d = dict(r)
            d["counts"] = json.loads(d.get("counts") or "{}")
            d["meta"] = json.loads(d.get("meta") or "{}")
            d["findings"] = [dict(x) for x in c.execute(
                "SELECT key,severity,title,what,why,fix,tool,evidence,snippet FROM findings WHERE scan_id=? ORDER BY id",
                (scan_id,)).fetchall()]
            return d
