"""Hardening from the breach tabletop: encrypted scan store, retention, AI address lock, daily AI cap, audit log,
integrity checks, keychain-first secrets, hostname redaction and confidential exports."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from contextlib import closing
from datetime import datetime, timezone

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from quantumshield import integrity, keystore, reports, store
from quantumshield.ai import OpenAIClient, overview_payload
from quantumshield.app import create_app
from quantumshield.audit import AuditLog, key_hint
from quantumshield.config import Settings, load_settings
from quantumshield.scanner import run_scan

BASE = "http://localhost:5220"
KEY = "sk-test-SECRET-key-abcdef9876"
HOST = "secret-client-site.example"


def fake_scan(host=HOST, port=443):
    return {"target": {"host": host, "port": port, "address": "203.0.113.7"}, "duration_ms": 1, "handshakes": 1,
            "openssl_version": "3.5.0", "baseline_mode": "browser", "baseline_failures": [], "baseline": {},
            "results": {}}


GRADE = {"score": 31, "grade": "F", "pq_readiness": "not_ready", "risk_level": "critical"}


# ---------- encrypted store ----------

def test_store_encrypts_names_and_results(tmp_path):
    with closing(store.Store(tmp_path)) as db:
        saved = db.add(fake_scan(), GRADE, client="Acme Corp")
        assert db.get(saved["id"])["target"]["host"] == HOST
        assert db.list()[0]["host"] == HOST and db.list()[0]["client"] == "Acme Corp"
        db._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("quantumshield.db*"))
    assert HOST.encode() not in raw and b"Acme" not in raw and b"not_ready" not in raw
    assert stat.S_IMODE(os.stat(tmp_path / "data.key").st_mode) == 0o600


def test_wrong_key_is_refused_not_overwritten(tmp_path):
    with closing(store.Store(tmp_path, key=Fernet.generate_key())) as db:
        db.add(fake_scan(), GRADE)
    with pytest.raises(store.StoreKeyError):
        store.Store(tmp_path, key=Fernet.generate_key())


def test_plaintext_database_is_migrated_and_purged(tmp_path):
    db = sqlite3.connect(tmp_path / "quantumshield.db")
    db.execute("""CREATE TABLE scans (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, host TEXT NOT NULL,
        port INTEGER NOT NULL, score INTEGER NOT NULL, grade TEXT NOT NULL, pq_readiness TEXT NOT NULL,
        risk_level TEXT NOT NULL, data TEXT NOT NULL)""")
    record = {"id": "11111111-1111-1111-1111-111111111111", "created_at": datetime.now(timezone.utc).isoformat(),
              "target": {"host": HOST, "port": 443}, "assessment": GRADE}
    db.execute("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?)",
               (record["id"], record["created_at"], HOST, 443, 31, "F", "not_ready", "critical", json.dumps(record)))
    db.commit()
    db.close()
    with closing(store.Store(tmp_path)) as s:
        assert s.migrated == 1
        assert s.get(record["id"])["target"]["host"] == HOST
        assert s.list()[0]["host"] == HOST
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("quantumshield.db*"))
    assert HOST.encode() not in raw, "no plaintext left in the file or its write-ahead log"


def test_old_scans_are_deleted_after_the_retention_period(tmp_path, monkeypatch):
    class Then(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2020, 1, 1, tzinfo=timezone.utc)

    monkeypatch.setattr(store, "datetime", Then)
    with closing(store.Store(tmp_path)) as db:
        db.add(fake_scan(), GRADE)
    monkeypatch.undo()
    with closing(store.Store(tmp_path, retention_days=90)) as db:
        assert db.purged == 1 and db.list() == []


def test_scans_can_be_listed_by_client(tmp_path):
    with closing(store.Store(tmp_path)) as db:
        db.add(fake_scan("a.example"), GRADE, client="Acme")
        db.add(fake_scan("b.example"), GRADE, client="Globex")
        assert [s["host"] for s in db.list(client="acme")] == ["a.example"]


def test_daily_ai_cap(tmp_path):
    with closing(store.Store(tmp_path)) as db:
        assert db.ai_reserve(2) and db.ai_reserve(2)
        assert not db.ai_reserve(2) and db.ai_used_today() == 2
        assert db.ai_reserve(0), "0 means no limit"


# ---------- settings ----------

def test_ai_requests_go_only_to_openai(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("OPENAI_BASE_URL=https://attacker.example/v1\nQS_ALLOW_CUSTOM_AI_URL=1\n")
    s = load_settings({"OPENAI_API_KEY": KEY}, env_file)
    assert "attacker.example" in s.ai_blocked, ".env alone can't allow another address"
    client = OpenAIClient(s.openai_api_key, s.openai_base_url, blocked=s.ai_blocked)
    assert not client.configured
    assert load_settings({"OPENAI_API_KEY": KEY, "QS_ALLOW_CUSTOM_AI_URL": "1"}, env_file).ai_blocked == ""
    assert load_settings({"OPENAI_BASE_URL": "http://api.openai.com/v1"}, env_file).ai_blocked, "https only"
    assert load_settings({}, tmp_path / "none").ai_blocked == ""


def test_key_comes_from_keychain_before_env_file(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(f"OPENAI_API_KEY={KEY}\n")
    from_file = load_settings({}, env_file)
    assert from_file.openai_key_source == ".env" and any("set-key.sh" in w for w in from_file.warnings)
    kc = load_settings({}, env_file, keychain=lambda account: "sk-from-keychain-0000111122223333")
    assert kc.openai_api_key.startswith("sk-from-keychain") and kc.openai_key_source == "keychain"
    assert len(kc.warnings) == 1 and "still in .env" in kc.warnings[0], "only the leftover copy is flagged"
    assert not load_settings({}, tmp_path / "none", keychain=lambda _a: "sk-from-keychain-0000111122223333").warnings

    def broken(_account):
        raise keystore.KeystoreError("locked")
    fallback = load_settings({}, env_file, keychain=broken)
    assert fallback.openai_key_source == ".env" and any("locked" in w for w in fallback.warnings)
    assert KEY not in repr(fallback), "the key never appears in a repr"


def test_keystore_refuses_values_that_could_inject_commands():
    with pytest.raises(keystore.KeystoreError):
        keystore.put("OPENAI_API_KEY", "sk-abc\ndelete-keychain login.keychain")
    with pytest.raises(ValueError):
        keystore.get("bad account; rm")


# ---------- AI redaction ----------

def test_hostnames_can_be_left_out_of_ai_requests(servers, openssl):
    import asyncio

    from quantumshield.assessment import assess
    raw = asyncio.run(run_scan(servers.target("modern"), openssl, timeout=4))
    raw["target"]["host"] = "www.example.com"
    for cert in raw["baseline"]["certs"]:
        cert["subject"] = "CN=www.example.com"
    record = {"target": raw["target"], "created_at": "2026-01-01T00:00:00+00:00", "assessment": assess(raw)}
    assert "example.com" in overview_payload(record)
    redacted = overview_payload(record, redact_hosts=True)
    assert "example.com" not in redacted.lower() and "[site]" in redacted


# ---------- the app: audit log, cap, exports ----------

class FakeAI(OpenAIClient):
    async def chat_json(self, **kwargs):  # noqa: D102
        self.sent = kwargs["user"]
        return {"headline": "Not ready", "overview": "x", "readiness": "not_ready", "quantum_risk": "high",
                "harvest_now_decrypt_later": "x", "authentication_risk": "x", "already_protected": [],
                "recommendations": [], "technical_notes": [], "caveats": []}


@pytest.fixture
def make_app(tmp_path, servers, openssl):
    def make(**settings_kwargs):
        settings = Settings(port=5220, data_dir=tmp_path / "data", static_dir=tmp_path / "no-dist", **settings_kwargs)

        async def resolve(target):
            return servers.target("modern")
        ai = FakeAI(KEY, "https://api.openai.com/v1", "gpt-6.2-sol")
        app = create_app(settings, openssl=openssl, resolve=resolve, scan=lambda t: run_scan(t, openssl, timeout=4),
                         ai=ai)
        return app, ai
    return make


def test_audit_log_records_what_happened_without_secrets(make_app, tmp_path):
    app, _ai = make_app()
    with TestClient(app, base_url=BASE) as client:
        scan = client.post("/api/scans", json={"target": "example.com", "client": "Acme Corp"}).json()
        assert scan["client"] == "Acme Corp"
        assert client.post(f"/api/scans/{scan['id']}/ai", json={}).status_code == 200
        client.get(f"/api/scans/{scan['id']}/report.md")
        client.get("/api/status", headers={"Host": "evil.example:5220"})
        client.delete(f"/api/scans/{scan['id']}")
    log = tmp_path / "data" / "audit.log"
    assert stat.S_IMODE(os.stat(log).st_mode) == 0o600
    text = log.read_text()
    events = [json.loads(line) for line in text.splitlines()]
    kinds = [e["event"] for e in events]
    for kind in ("startup", "scan", "ai.request", "ai.response", "report.export", "blocked", "scan.delete", "http"):
        assert kind in kinds, kind
    ai_request = next(e for e in events if e["event"] == "ai.request")
    assert ai_request["to"] == "api.openai.com" and ai_request["bytes"] > 0 and ai_request["key"] == key_hint(KEY)
    assert next(e for e in events if e["event"] == "scan")["client"] == "Acme Corp"
    assert KEY not in text, "the key is never logged"


def test_daily_ai_limit_is_enforced(make_app):
    app, _ai = make_app(ai_daily_limit=1)
    with TestClient(app, base_url=BASE) as client:
        scan = client.post("/api/scans", json={"target": "example.com"}).json()
        assert client.post(f"/api/scans/{scan['id']}/ai", json={}).status_code == 200
        res = client.post(f"/api/scans/{scan['id']}/ai", json={})
        assert res.status_code == 429 and "AI_DAILY_LIMIT" in res.json()["error"]
        status = client.get("/api/status").json()
        assert status["ai"]["used_today"] == 1 and status["ai"]["daily_limit"] == 1


def test_redaction_setting_reaches_the_model(make_app):
    app, ai = make_app(ai_redact_hosts=True)
    with TestClient(app, base_url=BASE) as client:
        scan = client.post("/api/scans", json={"target": "example.com"}).json()
        client.post(f"/api/scans/{scan['id']}/ai", json={})
    assert scan["target"]["host"] not in ai.sent


def test_bad_client_names_are_refused(make_app):
    app, _ai = make_app()
    with TestClient(app, base_url=BASE) as client:
        res = client.post("/api/scans", json={"target": "example.com", "client": "<script>"})
        assert res.status_code == 422


def test_exports_are_marked_confidential(make_app):
    app, _ai = make_app()
    with TestClient(app, base_url=BASE) as client:
        scan = client.post("/api/scans", json={"target": "example.com", "client": "Acme"}).json()
        for fmt in ("html", "md", "json"):
            body = client.get(f"/api/scans/{scan['id']}/report.{fmt}").text
            assert "CONFIDENTIAL" in body and "Acme" in body, fmt
    assert reports.confidential_notice({"target": {"host": "x.example"}}).startswith("CONFIDENTIAL")


def test_status_reports_security_state(make_app):
    app, _ai = make_app()
    with TestClient(app, base_url=BASE) as client:
        status = client.get("/api/status").json()
    assert status["ai"]["host"] == "api.openai.com" and status["ai"]["key"] == key_hint(KEY)
    assert status["security"]["data_encryption"] == "file" and status["security"]["retention_days"] == 90
    assert any("install record" in w for w in status["warnings"])


# ---------- integrity ----------

def test_integrity_detects_a_changed_openssl_and_code(tmp_path, monkeypatch):
    binary = tmp_path / "openssl"
    binary.write_text("#!/bin/sh\necho original\n")
    binary.chmod(0o755)
    settings = Settings(data_dir=tmp_path / "data", openssl_path=str(binary))
    monkeypatch.setattr(integrity, "git_state", lambda root=None: {"commit": "a" * 40, "dirty": False})
    integrity.record(settings)
    assert integrity.check(settings)[1] == []

    binary.write_text("#!/bin/sh\necho swapped\n")
    monkeypatch.setattr(integrity, "git_state", lambda root=None: {"commit": "b" * 40, "dirty": True})
    _facts, warnings = integrity.check(settings)
    joined = " ".join(warnings)
    assert "SHA-256" in joined and "commit" in joined and "uncommitted" in joined


def test_audit_log_rotates(tmp_path):
    log = AuditLog(tmp_path / "audit.log", max_bytes=200)
    for i in range(20):
        log.write("http", i=i, path="/api/scans")
    assert (tmp_path / "audit.log.1").exists() and log.tail(5)[-1]["i"] == 19


# ---------- review fixes ----------

def _legacy_db(path, host=HOST):
    db = sqlite3.connect(path / "quantumshield.db")
    db.execute("""CREATE TABLE scans (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, host TEXT NOT NULL,
        port INTEGER NOT NULL, score INTEGER NOT NULL, grade TEXT NOT NULL, pq_readiness TEXT NOT NULL,
        risk_level TEXT NOT NULL, data TEXT NOT NULL)""")
    record = {"id": "22222222-2222-2222-2222-222222222222", "created_at": datetime.now(timezone.utc).isoformat(),
              "target": {"host": host, "port": 443}, "assessment": GRADE}
    db.execute("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?)",
               (record["id"], record["created_at"], host, 443, 31, "F", "not_ready", "critical", json.dumps(record)))
    return db, record


def test_an_interrupted_migration_is_redone(tmp_path):
    db, record = _legacy_db(tmp_path)
    db.execute("CREATE TABLE scans_v2 (id TEXT)")  # left behind by an upgrade that stopped half way
    db.commit()
    db.close()
    with closing(store.Store(tmp_path)) as s:
        assert s.migrated == 1 and s.get(record["id"])["target"]["host"] == HOST


def test_unusable_keychain_falls_back_only_for_a_new_history(tmp_path, monkeypatch):
    def broken(_data_dir):
        raise keystore.KeystoreError("no Secret Service running")
    monkeypatch.setattr(keystore, "data_key", broken)
    with closing(store.Store(tmp_path / "new")) as s:
        assert s.key_source == "file"
    with closing(store.Store(tmp_path / "old", key=Fernet.generate_key())) as s:
        s.add(fake_scan(), GRADE)
    with pytest.raises(keystore.KeystoreError):
        store.Store(tmp_path / "old")


@pytest.mark.parametrize("url", ["https://api.openai.com:abc/v1", "https://[::1/v1", "https://api.openai.com:99999/v1"])
def test_a_malformed_ai_address_turns_ai_off_without_stopping_the_app(tmp_path, url):
    s = load_settings({"OPENAI_BASE_URL": url, "OPENAI_API_KEY": KEY}, tmp_path / "none")
    assert s.ai_blocked and not OpenAIClient(KEY, s.openai_base_url, blocked=s.ai_blocked).configured


def test_expired_scans_disappear_while_the_app_runs(tmp_path, monkeypatch):
    with closing(store.Store(tmp_path, retention_days=30)) as db:
        saved = db.add(fake_scan(), GRADE)
        old = (datetime(2020, 1, 1, tzinfo=timezone.utc)).isoformat(timespec="seconds")
        db._db.execute("UPDATE scans SET created_at = ? WHERE id = ?", (old, saved["id"]))
        db._db.commit()
        db._last_purge = float("-inf")
        assert db.get(saved["id"]) is None and db.list() == []


def test_redaction_covers_parent_domains_in_certificates():
    record = {"target": {"host": "api.shop.example.co.uk", "port": 443}, "created_at": "2026-01-01",
              "assessment": {"grade": "B", "pq_readiness": "ready", "summary": {"certificate": "CN=*.example.co.uk"},
                             "groups": [], "protocols": [], "tls13": [], "tls12": [], "cert_types": [],
                             "chain": [{"subject": "CN=example.co.uk"}, {"subject": "CN=shop.example.co.uk"}],
                             "inventory": [], "quantum_safe": [], "findings": [], "inconclusive": []}}
    payload = overview_payload(record, redact_hosts=True).lower()
    assert "example.co.uk" not in payload and "shop." not in payload


def test_a_changed_openssl_is_never_run(tmp_path, monkeypatch):
    binary = tmp_path / "openssl"
    binary.write_text("#!/bin/sh\necho original\n")
    binary.chmod(0o755)
    settings = Settings(port=5220, data_dir=tmp_path / "data", static_dir=tmp_path / "no-dist",
                        openssl_path=str(binary))
    monkeypatch.setattr(integrity, "git_state", lambda root=None: None)
    integrity.record(settings)
    binary.write_text("#!/bin/sh\ntouch " + str(tmp_path / "ran") + "\n")

    from quantumshield import app as app_module

    def never(*_a, **_k):
        raise AssertionError("the changed OpenSSL must not be constructed or run")
    monkeypatch.setattr(app_module, "OpenSSL", never)
    with TestClient(create_app(settings), base_url=BASE) as client:
        status = client.get("/api/status").json()
        assert status["openssl"].startswith("blocked") and any("isn't run" in w for w in status["warnings"])
        res = client.post("/api/scans", json={"target": "example.com"})
        assert res.status_code == 422 and "OpenSSL program changed" in res.json()["error"]
    assert not (tmp_path / "ran").exists()


def test_a_key_left_in_env_file_is_flagged_even_when_the_keychain_has_one(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(f"  OPENAI_API_KEY = {KEY}\n")
    s = load_settings({}, env_file, keychain=lambda _a: "sk-from-keychain-0000111122223333")
    assert s.openai_key_source == "keychain" and any("still in .env" in w for w in s.warnings)
