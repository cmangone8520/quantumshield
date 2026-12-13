import asyncio
import re
import urllib.request
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path

import httpx2
import pytest
from fastapi.testclient import TestClient
from pytest_bdd import given, parsers, scenarios, then, when

from quantumshield import store as storage
from quantumshield.ai import OpenAIClient
from quantumshield.app import create_app
from quantumshield.config import Settings
from quantumshield.scanner import ScanError
from quantumshield.store import Store
from quantumshield.target import ResolvedTarget
from tests.test_ai import BASE, KEY, OVERVIEW, mock  # noqa: F401

scenarios("features/application.feature")


def raw_scan(target):
    return {
        "target": {"host": target.host, "port": target.port, "address": target.address, "addresses": target.addresses},
        "baseline": {"protocol": "TLSv1.3", "group": "X25519", "verify_code": 0},
        "baseline_mode": "classical",
        "baseline_failures": [],
        "results": {kind: {} for kind in ("group", "protocol", "tls12", "tls13", "cert")},
        "duration_ms": 12,
        "handshakes": 1,
        "openssl_version": "fixture",
    }


async def resolve_fixture(target):
    return ResolvedTarget(target.host, target.port, "127.0.0.1", ["127.0.0.1"])


async def scan_fixture(target):
    return raw_scan(target)


@pytest.fixture
def app_factory(tmp_path, openssl):
    def make(*, resolve=resolve_fixture, scan=scan_fixture, ai=None, dist=None):
        return create_app(Settings(data_dir=tmp_path / "scans", static_dir=dist or tmp_path / "missing-dist"),
                          resolve=resolve, scan=scan, openssl=openssl, ai=ai)
    return make


def async_client(app):
    return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE)


@given("two scans at the parallel scan limit")
def scan_limit(app_factory, context):
    async def scan(target):
        gates = context["gates"]
        if target.host in gates:
            started, finish = gates[target.host]
            started.set()
            await finish.wait()
        if target.host == "failed.example":
            raise ScanError("Fixture connection failed")
        return raw_scan(target)

    context["app"] = app_factory(scan=scan)


@when("a third scan arrives and then retries after one scan fails")
def retry_scan(context):
    async def run():
        context["gates"] = gates = {host: (asyncio.Event(), asyncio.Event())
                                     for host in ("failed.example", "busy.example")}
        async with async_client(context["app"]) as client:
            async def scan(host):
                return await client.post("/api/scans", json={"target": host})

            first, second = (asyncio.create_task(scan(host)) for host in gates)
            try:
                await asyncio.wait_for(asyncio.gather(*(started.wait() for started, _ in gates.values())), timeout=5)
                context["rejected"] = await scan("retry.example")
                gates["failed.example"][1].set()
                context["failed"] = await first
                context["retry"] = await scan("retry.example")
            finally:
                for _, finish in gates.values():
                    finish.set()
                await asyncio.gather(first, second)
            context["history"] = (await client.get("/api/scans")).json()["scans"]

    asyncio.run(run())


@then("it is first rejected and later saved without a failed history entry")
def scan_recovery(context):
    assert context["rejected"].status_code == 429
    assert context["failed"].status_code == 422
    assert context["retry"].status_code == 200
    assert {scan["host"] for scan in context["history"]} == {"retry.example", "busy.example"}


@given("the scan API with a spy resolver")
def spy_resolver(app_factory, context):
    context["lookups"] = lookups = []

    async def resolve(target):
        lookups.append(target)
        return await resolve_fixture(target)

    context["app"] = app_factory(resolve=resolve)


@when("it receives a JSON scan request without a content length")
def request_without_length(context):
    async def chunks():
        yield b'{"target":"site.example"}'

    async def run():
        async with async_client(context["app"]) as client:
            request = client.build_request("POST", "/api/scans", headers={"Content-Type": "application/json"},
                                           content=chunks())
            assert "Content-Length" not in request.headers
            context["response"] = await client.send(request)
            context["history"] = (await client.get("/api/scans")).json()["scans"]

    asyncio.run(run())


@then("it returns 411 without resolving a destination or saving a scan")
def check_length_guard(context):
    assert context["response"].status_code == 411
    assert context["lookups"] == context["history"] == []


@given("a scan with an existing AI overview")
def saved_overview(app_factory, mock, context):
    app = app_factory(ai=OpenAIClient(KEY, mock.url, "fixture-model"))
    context["app"] = app
    with TestClient(app, base_url=BASE) as client:
        scan = client.post("/api/scans", json={"target": "site.example"})
        assert scan.status_code == 200
        context["scan_path"] = path = f'/api/scans/{scan.json()["id"]}'
        result = client.post(f"{path}/ai", json={})
        assert result.status_code == 200
        context["overview"] = result.json()["ai"]
        assert context["overview"]["headline"] == OVERVIEW["headline"]


@when(parsers.parse("regeneration fails because the provider returns {failure}"))
def failed_regeneration(context, failure, monkeypatch):
    def provider_response(*args, **kwargs):
        if failure == "a timeout":
            raise TimeoutError("timed out")
        if failure == "unreadable JSON":
            return BytesIO(b"not JSON")
        raise AssertionError(failure)

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", provider_response)
    with TestClient(context["app"], base_url=BASE) as client:
        path = context["scan_path"]
        context["response"] = client.post(f"{path}/ai", json={})
        context["restored"] = client.get(path).json()["ai"]


@then("the API reports a safe error and retains the old overview")
def retained_overview(context):
    response = context["response"]
    assert response.status_code == 502
    assert response.json()["error"] in {"OpenAI did not respond in time", "OpenAI returned an unreadable answer"}
    assert context["restored"] == context["overview"]


@given("a scan with an in-flight overview request")
def in_flight_overview(app_factory, context, monkeypatch):
    async def provider(self, **kwargs):
        context["calls"] += 1
        context["started"].set()
        await context["release"].wait()
        return OVERVIEW

    context["calls"] = 0
    monkeypatch.setattr(OpenAIClient, "chat_json", provider)
    context["app"] = app_factory(ai=OpenAIClient(KEY, "http://localhost", "fixture-model"))


@when("a second overview request arrives")
def duplicate_overview(context):
    async def run():
        context["started"], context["release"] = asyncio.Event(), asyncio.Event()
        async with async_client(context["app"]) as client:
            result = await client.post("/api/scans", json={"target": "site.example"})
            assert result.status_code == 200
            path = f'/api/scans/{result.json()["id"]}/ai'
            first = asyncio.create_task(client.post(path, json={}))
            try:
                await asyncio.wait_for(context["started"].wait(), timeout=5)
                context["duplicate"] = await asyncio.wait_for(client.post(path, json={}), timeout=5)
            finally:
                context["release"].set()
                context["first"] = await first

    asyncio.run(run())


@then("the API rejects the duplicate and calls the provider only once")
def rejected_overview(context):
    assert context["first"].status_code == 200
    assert context["duplicate"].status_code == 409
    assert context["calls"] == 1


@pytest.fixture
def store_folder(tmp_path, monkeypatch):
    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 1, 1, tzinfo=timezone.utc)

    monkeypatch.setattr(storage, "datetime", FrozenClock)
    return tmp_path / "history"


def save(store, port):
    target = ResolvedTarget("site.example", port, "127.0.0.1", ["127.0.0.1"])
    return store.add(raw_scan(target), {"score": 73, "grade": "B", "pq_readiness": "unknown", "risk_level": "medium"})


@given("scan history beyond the retention limit with two ports for one host")
def populated_history(store_folder, context):
    db = Store(store_folder)
    try:
        context["saved"] = [save(db, 443) for _ in range(501)] + [save(db, 8443)]
    finally:
        db.close()


@when("the database is reopened", target_fixture="db")
def reopened_store(store_folder):
    db = Store(store_folder)
    try:
        yield db
    finally:
        db.close()


@then("only the newest 500 scans remain and comparisons do not cross ports")
def check_retention(context, db):
    saved = context["saved"]
    assert [record["id"] for record in db.list()] == [record["id"] for record in reversed(saved[-500:])]
    assert db.get(saved[0]["id"]) is None
    assert db.get(saved[-1]["id"]) == saved[-1]
    assert db.previous(saved[-1]) is None
    assert db.previous(saved[-2])["id"] == saved[-3]["id"]


@given("three scans of one endpoint saved in the same second")
def simultaneous_history(store_folder, context):
    db = Store(store_folder)
    try:
        context["saved"] = [save(db, 443) for _ in range(3)]
    finally:
        db.close()


@when("their previous scans are requested", target_fixture="previous")
def previous_scans(store_folder, context):
    db = Store(store_folder)
    try:
        return [db.previous(db.get(scan["id"])) for scan in context["saved"]]
    finally:
        db.close()


@then("each points only to the immediately preceding scan, if any")
def check_previous(context, previous):
    first, second, _ = context["saved"]
    assert previous[0] is None
    assert previous[1]["id"] == first["id"]
    assert previous[2]["id"] == second["id"]


@given("the built dashboard served alongside an API with a local TLS server")
def built_dashboard(app_factory, servers, context):
    dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if not (dist / "index.html").is_file():
        pytest.skip("build the dashboard with npm run build to exercise the built assets")

    async def resolve(target):
        return servers.target("modern")

    context["app"] = app_factory(resolve=resolve, scan=None, dist=dist)


@when("a scan is started, reopened, and downloaded through that API")
def serve_and_scan(context):
    with TestClient(context["app"], base_url=BASE) as client:
        page = client.get("/")
        assert page.status_code == 200
        entry = re.search(r'<script[^>]+src="(/assets/[^"]+\.js)"', page.text)
        assert entry is not None
        context["asset"] = client.get(entry.group(1))
        created = client.post("/api/scans", json={"target": "site.example"})
        assert created.status_code == 200
        context["created"] = created.json()
        path = f'/api/scans/{created.json()["id"]}'
        context["history"] = client.get("/api/scans").json()["scans"]
        context["reopened"] = client.get(path).json()
        context["download"] = client.get(f"{path}/report.json")


@then("history, report, and download agree and the built dashboard assets are served")
def check_built_contract(context):
    asset, created, download = (context[k] for k in ("asset", "created", "download"))
    assert asset.status_code == 200
    assert "javascript" in asset.headers["Content-Type"] and asset.content
    assert context["reopened"] == created
    assert [(item["id"], item["score"]) for item in context["history"]] == [
        (created["id"], created["assessment"]["score"])
    ]
    assert download.status_code == 200 and download.headers["Content-Disposition"].startswith("attachment;")
    assert download.json()["assessment"] == created["assessment"]
    assert download.json()["raw"]["baseline"]["protocol"] == "TLSv1.3"
