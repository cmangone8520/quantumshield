from contextlib import closing
from datetime import datetime, timezone

from quantumshield import store


def test_previous_scan_uses_history_order_for_tied_timestamps(tmp_path, monkeypatch):
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 1, 1, tzinfo=timezone.utc)

    monkeypatch.setattr(store, "datetime", FixedDatetime)

    def add(db, port=443):
        return db.add(
            {"target": {"host": "example.com", "port": port}, "duration_ms": 0, "handshakes": 0,
             "openssl_version": "3.5.0", "baseline_mode": "browser", "baseline_failures": [],
             "baseline": {}, "results": {}},
            {"score": 90, "grade": "A", "pq_readiness": "ready", "risk_level": "low"},
        )

    with closing(store.Store(tmp_path)) as db:
        first = add(db)
        second = add(db)
        add(db, port=8443)
        third = add(db)

        assert db.previous(first) is None
        assert db.previous(second)["id"] == first["id"]
        assert db.previous(third)["id"] == second["id"]
