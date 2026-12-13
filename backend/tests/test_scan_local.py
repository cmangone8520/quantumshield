"""Real scans against local TLS servers."""

import asyncio

import pytest

from quantumshield.assessment import assess
from quantumshield.scanner import ScanError, run_scan
from quantumshield.target import ResolvedTarget


def scan(servers, openssl, name):
    raw = asyncio.run(run_scan(servers.target(name), openssl, timeout=4))
    return raw, assess(raw)


def status(items, id_):
    return next(i["status"] for i in items if i["id"] == id_)


def test_modern_server(requires_pq, servers, openssl):
    raw, a = scan(servers, openssl, "modern")
    assert raw["baseline"]["group"] == "X25519MLKEM768"
    assert a["pq_readiness"] == "ready" and a["summary"]["pq_key_exchange"] == "default"
    assert status(a["groups"], "X25519MLKEM768") == "yes"
    assert status(a["groups"], "SecP384r1MLKEM1024") == "no"
    assert status(a["groups"], "X448") == "no"
    assert status(a["protocols"], "TLSv1.3") == "yes"
    assert status(a["protocols"], "TLSv1") == "no" and status(a["protocols"], "TLSv1.1") == "no"
    assert status(a["tls12"], "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384") == "yes"
    assert status(a["tls12"], "TLS_RSA_WITH_AES_128_GCM_SHA256") == "no"
    # Both certificates are found, each with its real key.
    certs = {t["id"]: t for t in a["cert_types"]}
    assert certs["ecdsa"]["status"] == "yes" and certs["ecdsa"]["leaf"]["key_label"] == "ECDSA P-256"
    assert certs["rsa"]["status"] == "yes" and certs["rsa"]["leaf"]["key_label"] == "RSA 2048-bit"
    assert certs["mldsa"]["status"] == "no"
    assert a["quantum_safe"] == ["Key exchange: X25519 + ML-KEM-768 (hybrid)"]
    ids = {f["id"] for f in a["findings"]}
    assert "pq-none" not in ids and "static-rsa" not in ids and "legacy-tls" not in ids
    assert "untrusted" in ids, "self-signed test certificate"
    assert a["inconclusive"] == 0


def test_legacy_server(servers, openssl):
    raw, a = scan(servers, openssl, "legacy")
    assert a["pq_readiness"] == ("not_ready" if openssl.supports_pq else "unknown")
    assert status(a["protocols"], "TLSv1") == "yes"
    assert status(a["protocols"], "TLSv1.3") == "no"
    assert status(a["tls12"], "TLS_RSA_WITH_AES_128_CBC_SHA") == "yes"
    ids = {f["id"] for f in a["findings"]}
    assert {"no-tls13", "legacy-tls", "static-rsa", "cbc"} <= ids
    assert ("pq-none" if openssl.supports_pq else "pq-untestable") in ids
    assert any(i["algorithm"] == "RSA key transport" for i in a["inventory"])
    assert a["grade"] in ("D", "F")
    assert a["inconclusive"] == 0


def test_post_quantum_certificate(requires_pq, servers, openssl):
    raw, a = scan(servers, openssl, "mldsa")
    assert raw["baseline"]["certs"][0]["key_type"] == "ML-DSA-65"
    mldsa = next(t for t in a["cert_types"] if t["id"] == "mldsa")
    assert mldsa["status"] == "yes"
    assert "Certificate: ML-DSA-65" in a["quantum_safe"]
    assert not any(i["component"] == "Server certificate" for i in a["inventory"])


def test_server_that_drops_post_quantum_key_shares(requires_pq, servers, openssl):
    raw, a = scan(servers, openssl, "intolerant")
    assert raw["baseline_mode"] == "classical"
    assert {"pq-intolerant", "pq-none"} <= {f["id"] for f in a["findings"]}
    assert a["pq_readiness"] == "not_ready"


def test_nothing_listening(openssl):
    from tests.conftest import free_port
    target = ResolvedTarget("localhost", free_port(), "127.0.0.1", ["127.0.0.1"])
    with pytest.raises(ScanError, match="refused"):
        asyncio.run(run_scan(target, openssl, timeout=3))


def test_server_cannot_fake_results_with_data_after_the_handshake(servers, openssl):
    raw, a = scan(servers, openssl, "talkative")
    assert raw["baseline"]["protocol"] == "TLSv1.2"
    assert raw["baseline"]["group"] != "X25519MLKEM768"
    assert raw["baseline"]["verify_code"] != 0
    assert a["pq_readiness"] == ("not_ready" if openssl.supports_pq else "unknown")
    assert {("pq-none" if openssl.supports_pq else "pq-untestable"), "untrusted"} <= {f["id"] for f in a["findings"]}
    assert all(len(r.get("certs") or []) <= 1 for r in raw["results"]["cert"].values())


def test_server_cannot_fake_results_through_its_certificate_name(servers, openssl):
    raw, a = scan(servers, openssl, "fakename")
    assert raw["baseline"]["verify_code"] != 0
    assert raw["baseline"]["group"] == "P-256"
    assert a["summary"]["trusted"] is False
    assert "untrusted" in {f["id"] for f in a["findings"]}
    assert a["pq_readiness"] == ("not_ready" if openssl.supports_pq else "unknown")
