"""Scan time limits and settings."""

import asyncio
import time

from quantumshield.config import load_settings
from quantumshield.openssl import Handshake
from quantumshield.scanner import run_scan
from quantumshield.target import ResolvedTarget

TARGET = ResolvedTarget("example.com", 443, "93.184.215.14", ["93.184.215.14"])


class FakeOpenSSL:
    supports_pq = True
    version_text = "3.6.2"


def stalling_server(delay: float):
    """Answers the first handshake, then every other one times out."""
    calls = {"n": 0}

    async def handshake(target, options, *, timeout, with_certs=False):
        calls["n"] += 1
        if calls["n"] == 1:
            return Handshake(ok=True, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", group="X25519", verify_code=0)
        await asyncio.sleep(delay)
        return Handshake(ok=False, error="timeout")
    return handshake, calls


def test_retries_stop_at_the_deadline():
    handshake, calls = stalling_server(0.01)
    started = time.monotonic()
    raw = asyncio.run(run_scan(TARGET, FakeOpenSSL(), handshake=handshake, retry_deadline=0))
    probes = sum(len(v) for v in raw["results"].values())
    assert calls["n"] == 1 + probes, "no one-at-a-time retries once the deadline has passed"
    assert time.monotonic() - started < 5
    assert all(r["error"] == "timeout" for v in raw["results"].values() for r in v.values())


def test_retries_run_before_the_deadline():
    handshake, calls = stalling_server(0.0)
    raw = asyncio.run(run_scan(TARGET, FakeOpenSSL(), handshake=handshake))
    probes = sum(len(v) for v in raw["results"].values())
    assert calls["n"] == 1 + 2 * probes


def test_development_mode_comes_only_from_the_real_environment(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("QS_DEV=1\nPORT=6001\n")
    from_file = load_settings({}, env_file)
    assert from_file.port == 6001, ".env settings still apply"
    assert from_file.dev_origins == [], "but not development mode"
    assert "http://localhost:5173" in load_settings({"QS_DEV": "1"}, env_file).allowed_origins
