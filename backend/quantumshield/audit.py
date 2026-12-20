"""Audit log: one JSON object per line in data/audit.log, readable only by you.

It records what happened and when, so an incident can be scoped afterwards: every API request, every scan target,
every AI request (where it went and how much was sent), report exports, blocked requests, and what the app was
running at startup (code commit, OpenSSL binary and hash, AI address, which key). Secrets are never written.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024  # then the log moves to audit.log.1 (one old file is kept)


class AuditLog:
    def __init__(self, path: Path | None, max_bytes: int = MAX_BYTES):
        self.path = Path(path) if path else None
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._warned = False
        if self.path:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def write(self, event: str, **fields: object) -> None:
        if not self.path:
            return
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": event, **fields}
        line = json.dumps(entry, ensure_ascii=False, default=str, separators=(",", ":")) + "\n"
        try:
            with self._lock:
                if self.path.exists() and self.path.stat().st_size > self.max_bytes:
                    os.replace(self.path, self.path.with_name(self.path.name + ".1"))
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as f:
                    f.write(line)
        except OSError as e:  # the log must never break the app
            if not self._warned:
                self._warned = True
                print(f"Warning: couldn't write the audit log {self.path}: {e}", file=sys.stderr)

    def tail(self, n: int = 200) -> list[dict]:
        if not self.path or not self.path.exists():
            return []
        with self._lock:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out


def key_hint(key: str) -> str:
    """The last four characters, the way OpenAI's dashboard identifies keys; never the key itself."""
    return f"…{key[-4:]}" if len(key) >= 12 else ""
