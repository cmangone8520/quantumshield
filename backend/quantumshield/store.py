"""Saved scans in SQLite (data/quantumshield.db). Only your account can read the folder and database."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

MAX_SCANS = 500


class Store:
    def __init__(self, data_dir: str | Path):
        self.dir = Path(data_dir)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.dir / "quantumshield.db"
        self._lock = threading.Lock()
        # Create the database readable only by you; SQLite gives its -wal and -shm files the same permissions.
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        os.chmod(self.path, 0o600)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("""CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY, created_at TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
            score INTEGER NOT NULL, grade TEXT NOT NULL, pq_readiness TEXT NOT NULL, risk_level TEXT NOT NULL,
            data TEXT NOT NULL)""")
        self._db.execute("CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC)")
        self._db.commit()

    @staticmethod
    def _summary(row: sqlite3.Row | tuple) -> dict:
        id_, created_at, host, port, score, grade, pq, risk = row[:8]
        return {"id": id_, "created_at": created_at, "host": host, "port": port, "score": score, "grade": grade,
                "pq_readiness": pq, "risk_level": risk}

    def add(self, scan: dict, assessment: dict) -> dict:
        record = {
            "id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "target": scan["target"],
            "duration_ms": scan["duration_ms"],
            "handshakes": scan["handshakes"],
            "openssl_version": scan["openssl_version"],
            "assessment": assessment,
            "raw": {k: scan[k] for k in ("baseline_mode", "baseline_failures", "baseline", "results")},
        }
        with self._lock:
            self._db.execute(
                "INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?)",
                (record["id"], record["created_at"], scan["target"]["host"], scan["target"]["port"],
                 assessment["score"], assessment["grade"], assessment["pq_readiness"], assessment["risk_level"],
                 json.dumps(record)))
            self._db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?)",
                             (MAX_SCANS,))
            self._db.commit()
        return record

    def list(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT id, created_at, host, port, score, grade, pq_readiness, risk_level "
                                    "FROM scans ORDER BY created_at DESC, rowid DESC").fetchall()
        return [self._summary(r) for r in rows]

    def get(self, scan_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT data FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def previous(self, record: dict) -> dict | None:
        """The scan of the same host and port just before this one, for comparison."""
        with self._lock:
            row = self._db.execute(
                "SELECT prior.id, prior.created_at, prior.host, prior.port, prior.score, prior.grade, "
                "prior.pq_readiness, prior.risk_level FROM scans AS prior "
                "JOIN scans AS current ON prior.host = current.host AND prior.port = current.port "
                "WHERE current.id = ? AND (prior.created_at, prior.rowid) < (current.created_at, current.rowid) "
                "ORDER BY prior.created_at DESC, prior.rowid DESC LIMIT 1",
                (record["id"],)).fetchone()
        return self._summary(row) if row else None

    def set_ai(self, scan_id: str, ai: dict) -> dict | None:
        """Saves an AI overview with the scan (replacing any earlier one)."""
        with self._lock:
            row = self._db.execute("SELECT data FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            record = json.loads(row[0])
            record["ai"] = ai
            self._db.execute("UPDATE scans SET data = ? WHERE id = ?", (json.dumps(record), scan_id))
            self._db.commit()
        return record

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self._db.commit()
        return cur.rowcount > 0

    def close(self) -> None:
        self._db.close()
