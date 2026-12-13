"""The API end to end: a real scan of a local server, saved scans, exports and the local-only protections."""

import asyncio
import json
import os
import stat

import pytest
from fastapi.testclient import TestClient

from quantumshield.app import create_app
from quantumshield.config import Settings
from quantumshield.scanner import run_scan
from quantumshield.target import ResolvedTarget, resolve_target

BASE = "http://localhost:5220"


@pytest.fixture
def app_factory(tmp_path, servers, openssl):
    def make(**kwargs):
        settings = Settings(port=5220, data_dir=tmp_path / "data", static_dir=tmp_path / "no-dist")

        async def resolve(target):
            # Every public name "resolves" to the local modern test server.
            return servers.target("modern")
        kwargs.setdefault("resolve", resolve)
        kwargs.setdefault("scan", lambda t: run_scan(t, openssl, timeout=4))
        return create_app(settings, openssl=openssl, **kwargs)
    return make


@pytest.fixture
def client(app_factory):
    with TestClient(app_factory(), base_url=BASE) as c:
        yield c


def test_scan_list_get_compare_export_delete(client, tmp_path, openssl):
    status = client.get("/api/status").json()
    assert status["post_quantum_tests"] is openssl.supports_pq

    first = client.post("/api/scans", json={"target": "https://example.com/path"})
    assert first.status_code == 200, first.text
    scan = first.json()
    assert scan["target"]["host"] == "localhost"
    assert scan["assessment"]["pq_readiness"] == ("ready" if openssl.supports_pq else "unknown")
    assert scan["previous"] is None
    assert "raw" not in scan, "the dashboard gets the assessment, not raw handshakes"

    second = client.post("/api/scans", json={"target": "example.com"}).json()
    assert second["previous"]["id"] == scan["id"], "compared with the earlier scan of the same host"
    assert [s["id"] for s in client.get("/api/scans").json()["scans"]] == [second["id"], scan["id"]]
    assert client.get(f"/api/scans/{scan['id']}").json()["assessment"]["score"] == scan["assessment"]["score"]

    js = client.get(f"/api/scans/{scan['id']}/report.json")
    assert js.headers["content-disposition"].startswith('attachment; filename="quantumshield-localhost-')
    group = "X25519MLKEM768" if openssl.supports_pq else "X25519"
    assert json.loads(js.text)["raw"]["baseline"]["group"] == group, "JSON export keeps the evidence"
    md = client.get(f"/api/scans/{scan['id']}/report.md")
    assert md.headers["content-type"].startswith("text/markdown") and "## Findings" in md.text
    page = client.get(f"/api/scans/{scan['id']}/report.html")
    assert "<script" not in page.text
    assert page.headers["content-security-policy"].startswith("default-src 'none'")
    assert client.get(f"/api/scans/{scan['id']}/report.pdf").status_code == 404

    assert client.delete(f"/api/scans/{scan['id']}").json() == {"deleted": True}
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404
    assert client.get("/api/scans/not-a-uuid").status_code == 404

    data = tmp_path / "data"
    assert stat.S_IMODE(os.stat(data).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(data / "quantumshield.db").st_mode) == 0o600


def test_invalid_and_private_targets(app_factory):
    async def resolver(host, port):
        return ["10.1.2.3"]
    app = app_factory(resolve=lambda t: resolve_target(t, resolver))
    with TestClient(app, base_url=BASE) as client:
        res = client.post("/api/scans", json={"target": "intranet.example.com"})
        assert res.status_code == 422 and "private or reserved" in res.json()["error"]
        assert client.post("/api/scans", json={"target": "localhost"}).status_code == 422
        assert client.post("/api/scans", json={"target": "http://127.0.0.1"}).status_code == 422
        assert client.post("/api/scans", json={}).status_code == 400
        assert client.post("/api/scans", json={"target": "x" * 301}).status_code == 400


def test_one_scan_per_target_at_a_time(app_factory):
    gate = asyncio.Event()

    async def slow_scan(target):
        await gate.wait()
        raise AssertionError("not reached")

    async def run():
        import httpx2 as httpx
        app = app_factory(scan=slow_scan)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            first = asyncio.create_task(client.post("/api/scans", json={"target": "example.com"}))
            await asyncio.sleep(0.2)
            again = await client.post("/api/scans", json={"target": "example.com"})
            assert again.status_code == 409
            first.cancel()
    asyncio.run(run())


def test_local_only_protections(client):
    # DNS rebinding: a page on evil.example that resolves to 127.0.0.1 sends Host: evil.example.
    assert client.get("/api/scans", headers={"Host": "evil.example:5220"}).status_code == 421
    assert client.get("/api/scans", headers={"Host": "127.0.0.1:5220"}).status_code == 200
    # Other websites can't start or delete scans through your browser.
    cross = client.post("/api/scans", json={"target": "example.com"}, headers={"Origin": "https://evil.example"})
    assert cross.status_code == 403
    assert client.delete("/api/scans/00000000-0000-0000-0000-000000000000",
                         headers={"Origin": "null"}).status_code == 403
    # Only JSON, with a length, and small.
    assert client.post("/api/scans", content="target=x", headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 415
    big = json.dumps({"target": "a" * 20000})
    assert client.post("/api/scans", content=big, headers={"Content-Type": "application/json"}).status_code == 413
    res = client.get("/api/scans")
    assert "script-src 'self'" in res.headers["content-security-policy"]
    assert res.headers["x-content-type-options"] == "nosniff"
    assert res.headers["cache-control"] == "no-store"
    assert client.get("/api/nothing").status_code == 404


def test_dashboard_files(tmp_path, openssl):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>QuantumShield</title>")
    (dist / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path / "secret.txt").write_text("secret")
    app = create_app(Settings(port=5220, data_dir=tmp_path / "data", static_dir=dist), openssl=openssl)
    with TestClient(app, base_url=BASE) as client:
        assert "QuantumShield" in client.get("/").text
        assert "QuantumShield" in client.get("/history/whatever").text, "app routes get the page"
        assert client.get("/assets/app.js").text == "console.log(1)"
        assert "secret" not in client.get("/../secret.txt").text
        assert "secret" not in client.get("/%2e%2e/secret.txt").text
        assert client.get("/assets/../../secret.txt").status_code == 404 or "secret" not in client.get("/assets/../../secret.txt").text
