"""Saved scans in SQLite (data/quantumshield.db), encrypted, readable only by your account.

Every scan, including the site's name, is encrypted with Fernet (AES-128-CBC with HMAC-SHA256). The key is kept in
the keychain (see keystore.py), so a copy of the database on its own reveals nothing: not which sites were scanned,
nor their weaknesses. Comparisons with an earlier scan of the same site use a keyed hash of host:port, never the name.

Scans older than the retention period (SCAN_RETENTION_DAYS, default 90) are deleted, and at most 500 are kept.
Deleted rows are overwritten (SQLite secure_delete), so they don't linger in free pages of the file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

MAX_SCANS = 500
CANARY = b"quantumshield-store-v2"


class StoreKeyError(Exception):
    """The database was encrypted with a key that isn't available now."""


class Store:
    def __init__(self, data_dir: str | Path, *, key: bytes | None = None, retention_days: int = 0):
        self.dir = Path(data_dir)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.dir / "quantumshield.db"
        self.retention_days = retention_days
        if key is None:
            key, self.key_source = self._load_key()
        else:
            self.key_source = "provided"
        self._last_purge = float("-inf")
        self._fernet = Fernet(key)
        self._mac_key = hmac.new(key, b"target-mac", hashlib.sha256).digest()
        self._lock = threading.Lock()
        # Create the database readable only by you; SQLite gives its -wal and -shm files the same permissions.
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        os.chmod(self.path, 0o600)
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA secure_delete=ON")
        self._db.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL)")
        self._db.execute("CREATE TABLE IF NOT EXISTS ai_usage (day TEXT PRIMARY KEY, count INTEGER NOT NULL)")
        self._check_key()
        self.migrated = self._migrate_plaintext()
        self._db.execute("""CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY, created_at TEXT NOT NULL, target_mac TEXT NOT NULL,
            summary BLOB NOT NULL, data BLOB NOT NULL)""")
        self._db.execute("CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC)")
        self._db.execute("CREATE INDEX IF NOT EXISTS scans_target ON scans(target_mac)")
        self._db.commit()
        self.purged = self.purge()

    def _load_key(self) -> tuple[bytes, str]:
        """The keychain's data key. If the keychain can't be used (locked, or no Secret Service running on Linux),
        a new, empty history falls back to a key file; an existing encrypted history needs its key, so that fails."""
        from .keystore import KeystoreError, data_key, file_key
        try:
            return data_key(self.dir)
        except KeystoreError:
            if self._has_canary():
                raise
            return file_key(self.dir), "file"

    def _has_canary(self) -> bool:
        if not self.path.exists():
            return False
        try:
            with closing(sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)) as db:
                return db.execute("SELECT 1 FROM meta WHERE k = 'canary'").fetchone() is not None
        except sqlite3.Error:
            return False

    # ---------- encryption ----------

    def _enc(self, obj: object) -> bytes:
        return self._fernet.encrypt(json.dumps(obj).encode())

    def _dec(self, blob: bytes) -> dict:
        return json.loads(self._fernet.decrypt(blob))

    def _target_mac(self, host: str, port: int) -> str:
        return hmac.new(self._mac_key, f"{host.lower()}:{port}".encode(), hashlib.sha256).hexdigest()

    def _check_key(self) -> None:
        row = self._db.execute("SELECT v FROM meta WHERE k = 'canary'").fetchone()
        if row is None:
            self._db.execute("INSERT INTO meta VALUES ('canary', ?)", (self._fernet.encrypt(CANARY),))
            self._db.commit()
            return
        try:
            ok = self._fernet.decrypt(row[0]) == CANARY
        except InvalidToken:
            ok = False
        if not ok:
            raise StoreKeyError(
                f"The saved scans in {self.path} were encrypted with a different key than the one available "
                f"({self.key_source}). Restore the keychain item 'quantumshield / DATA_KEY', or move the data folder "
                "aside to start with an empty history.")

    def _migrate_plaintext(self) -> int:
        """Encrypts a database written by an earlier version (plain host names and JSON), then purges the plaintext."""
        columns = [r[1] for r in self._db.execute("PRAGMA table_info(scans)")]
        if "host" not in columns:
            return 0
        rows = self._db.execute("SELECT id, created_at, host, port, score, grade, pq_readiness, risk_level, data "
                                "FROM scans").fetchall()
        self._db.commit()
        # One explicit transaction, so an interrupted upgrade leaves the old table untouched and is simply redone.
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute("DROP TABLE IF EXISTS scans_v2")
            self._db.execute("""CREATE TABLE scans_v2 (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, target_mac TEXT NOT NULL,
                summary BLOB NOT NULL, data BLOB NOT NULL)""")
            for id_, created_at, host, port, score, grade, pq, risk, data in rows:
                summary = {"host": host, "port": port, "score": score, "grade": grade, "pq_readiness": pq,
                           "risk_level": risk, "client": None}
                self._db.execute("INSERT INTO scans_v2 VALUES (?,?,?,?,?)",
                                 (id_, created_at, self._target_mac(host, port), self._enc(summary),
                                  self._fernet.encrypt(data.encode() if isinstance(data, str) else data)))
            self._db.execute("DROP TABLE scans")
            self._db.execute("ALTER TABLE scans_v2 RENAME TO scans")
            self._db.execute("COMMIT")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        # Rewrite the file and empty the write-ahead log so no plaintext page survives.
        self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self._db.execute("VACUUM")
        self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return len(rows)

    # ---------- scans ----------

    @staticmethod
    def _summary(id_: str, created_at: str, s: dict) -> dict:
        return {"id": id_, "created_at": created_at, "host": s["host"], "port": s["port"], "score": s["score"],
                "grade": s["grade"], "pq_readiness": s["pq_readiness"], "risk_level": s["risk_level"],
                "client": s.get("client")}

    def add(self, scan: dict, assessment: dict, client: str | None = None) -> dict:
        record = {
            "id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "client": client or None,
            "target": scan["target"],
            "duration_ms": scan["duration_ms"],
            "handshakes": scan["handshakes"],
            "openssl_version": scan["openssl_version"],
            "assessment": assessment,
            "raw": {k: scan[k] for k in ("baseline_mode", "baseline_failures", "baseline", "results")},
        }
        host, port = scan["target"]["host"], scan["target"]["port"]
        summary = {"host": host, "port": port, "score": assessment["score"], "grade": assessment["grade"],
                   "pq_readiness": assessment["pq_readiness"], "risk_level": assessment["risk_level"],
                   "client": record["client"]}
        with self._lock:
            self._db.execute("INSERT INTO scans VALUES (?,?,?,?,?)",
                             (record["id"], record["created_at"], self._target_mac(host, port), self._enc(summary),
                              self._enc(record)))
            self._db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?)",
                             (MAX_SCANS,))
            self._db.commit()
        return record

    def purge(self) -> int:
        """Deletes scans older than the retention period; returns how many."""
        self._last_purge = time.monotonic()
        if not self.retention_days:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.retention_days)).isoformat(timespec="seconds")
        with self._lock:
            cur = self._db.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
            self._db.commit()
        return cur.rowcount

    def _maybe_purge(self) -> None:
        # Scans that age past the limit while the app runs disappear within a minute, not at the next restart.
        if self.retention_days and time.monotonic() - self._last_purge > 60:
            self.purge()

    def list(self, client: str | None = None) -> list[dict]:
        self._maybe_purge()
        with self._lock:
            rows = self._db.execute("SELECT id, created_at, summary FROM scans ORDER BY created_at DESC, rowid DESC"
                                    ).fetchall()
        out = [self._summary(i, c, self._dec(s)) for i, c, s in rows]
        return [r for r in out if (r["client"] or "").casefold() == client.casefold()] if client else out

    def get(self, scan_id: str) -> dict | None:
        self._maybe_purge()
        with self._lock:
            row = self._db.execute("SELECT data FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._dec(row[0]) if row else None

    def previous(self, record: dict) -> dict | None:
        """The scan of the same host and port just before this one, for comparison."""
        mac = self._target_mac(record["target"]["host"], record["target"]["port"])
        with self._lock:
            row = self._db.execute(
                "SELECT id, created_at, summary FROM scans "
                "WHERE target_mac = ? AND (created_at, rowid) < "
                "(SELECT created_at, rowid FROM scans WHERE id = ?) ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (mac, record["id"])).fetchone()
        return self._summary(row[0], row[1], self._dec(row[2])) if row else None

    def set_ai(self, scan_id: str, ai: dict) -> dict | None:
        """Saves an AI overview with the scan (replacing any earlier one)."""
        with self._lock:
            row = self._db.execute("SELECT data FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            record = self._dec(row[0])
            record["ai"] = ai
            self._db.execute("UPDATE scans SET data = ? WHERE id = ?", (self._enc(record), scan_id))
            self._db.commit()
        return record

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self._db.commit()
        return cur.rowcount > 0

    # ---------- AI usage (a daily cap, so a misused key can't run up costs through this app) ----------

    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).date().isoformat()

    def ai_used_today(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT count FROM ai_usage WHERE day = ?", (self._today(),)).fetchone()
        return row[0] if row else 0

    def ai_reserve(self, limit: int) -> bool:
        """Counts one AI request against today's limit; False (and nothing counted) if the limit is reached."""
        day = self._today()
        with self._lock:
            row = self._db.execute("SELECT count FROM ai_usage WHERE day = ?", (day,)).fetchone()
            used = row[0] if row else 0
            if limit and used >= limit:
                return False
            self._db.execute("INSERT INTO ai_usage VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET count = count + 1",
                             (day,))
            self._db.commit()
        return True

    def close(self) -> None:
        self._db.close()
