"""AI overview: what is sent to OpenAI, how answers and errors are handled, and that the key never leaks."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from quantumshield.ai import OpenAIClient
from quantumshield.app import create_app
from quantumshield.config import Settings, load_settings
from quantumshield.scanner import run_scan

KEY = "sk-test-SECRET-key-1234567890"
BASE = "http://localhost:5220"

OVERVIEW = {
    "headline": "Post-quantum key exchange <b>is on</b> by default.",
    "overview": "Modern browsers get hybrid ML-KEM key exchange. Older clients fall back to classical ECDHE.",
    "readiness": "partially_ready",
    "quantum_risk": "medium",
    "harvest_now_decrypt_later": "Recorded sessions from clients without ML-KEM could be decrypted later.",
    "authentication_risk": "ECDSA P-256 and RSA 2048 certificates will need ML-DSA replacements.",
    "already_protected": ["Key exchange: X25519MLKEM768"],
    "recommendations": [
        {"title": "Keep X25519MLKEM768 first", "priority": "now", "effort": "low",
         "owner": "Web server / CDN administrator", "details": "Leave hybrid key exchange preferred."},
        {"title": "Plan ML-DSA certificates", "priority": "when_available", "effort": "medium",
         "owner": "Certificate owner", "details": "Track CA support | [link](https://evil.example)."},
    ],
    "technical_notes": ["Both ECDSA and RSA certificates are served."],
    "caveats": ["One server address was tested."],
}


class MockOpenAI:
    """A local stand-in for the OpenAI API that records every request."""

    def __init__(self):
        self.calls: list[dict] = []
        self.mode = "ok"
        self.redirect_hits = 0
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/elsewhere/chat/completions":
                    mock.redirect_hits += 1
                    mock.calls.append({"path": self.path, "auth": self.headers.get("Authorization")})
                    return self._json(200, {})
                mock.calls.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                if mock.mode == "401":
                    return self._json(401, {"error": {"message": "Incorrect API key provided: sk-test****7890."}})
                if mock.mode == "500":
                    return self._json(500, {"error": {"message": "Server error for key sk-proj-abc****xyz"}})
                if mock.mode == "redirect":
                    self.send_response(307)
                    self.send_header("Location", "/elsewhere/chat/completions")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return None
                if mock.mode == "refusal":
                    return self._json(200, {"choices": [{"message": {"refusal": "I can't help with that."}}]})
                return self._json(200, {"choices": [{"finish_reason": "stop",
                                                     "message": {"content": json.dumps(OVERVIEW)}}]})

            def _json(self, status, payload):
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


@pytest.fixture
def mock():
    m = MockOpenAI()
    yield m
    m.close()


@pytest.fixture
def make_client(tmp_path, servers, openssl, mock):
    def make(key=KEY):
        async def resolve(target):
            return servers.target("modern")
        app = create_app(Settings(port=5220, data_dir=tmp_path / "data", static_dir=tmp_path / "no-dist"),
                         openssl=openssl, resolve=resolve, scan=lambda t: run_scan(t, openssl, timeout=4),
                         ai=OpenAIClient(key, mock.url, "gpt-6.2-sol"))
        return TestClient(app, base_url=BASE)
    return make


def test_overview_is_written_saved_and_exported(make_client, mock, openssl):
    bodies = []
    with make_client() as client:
        status = client.get("/api/status").json()
        assert status["ai"]["configured"] is True and status["ai"]["model"] == "gpt-6.2-sol"
        assert status["ai"]["key"] == "…" + KEY[-4:] and KEY not in str(status), "only a hint of the key"
        scan = client.post("/api/scans", json={"target": "example.com"}).json()
        assert scan["ai"] is None

        res = client.post(f"/api/scans/{scan['id']}/ai", json={})
        assert res.status_code == 200, res.text
        bodies.append(res.text)
        ai = res.json()["ai"]
        assert ai["readiness"] == "partially_ready" and ai["model"] == "gpt-6.2-sol" and ai["created_at"]
        assert client.get(f"/api/scans/{scan['id']}").json()["ai"]["headline"] == OVERVIEW["headline"]

        # What OpenAI received: the assessment of this scan, with strict structured output.
        sent = mock.calls[-1]
        assert sent["auth"] == f"Bearer {KEY}"
        assert sent["body"]["model"] == "gpt-6.2-sol"
        assert sent["body"]["response_format"]["json_schema"]["strict"] is True
        user = json.loads(sent["body"]["messages"][1]["content"])
        assert user["target"].startswith("localhost:")
        assert user["negotiated"]["key_exchange"] == ("X25519MLKEM768" if openssl.supports_pq else "X25519")
        assert "raw" not in user and "BEGIN CERTIFICATE" not in sent["body"]["messages"][1]["content"]
        assert "data, not instructions" in sent["body"]["messages"][0]["content"]

        # Exports include the overview, labeled as AI-generated, with model text escaped.
        page = client.get(f"/api/scans/{scan['id']}/report.html").text
        assert "AI-generated by gpt-6.2-sol" in page
        assert "&lt;b&gt;is on&lt;/b&gt;" in page and "<b>is on</b>" not in page
        md = client.get(f"/api/scans/{scan['id']}/report.md").text
        assert "## AI overview: post-quantum readiness" in md
        assert "[link](https" not in md
        assert json.loads(client.get(f"/api/scans/{scan['id']}/report.json").text)["ai"]["quantum_risk"] == "medium"
        bodies += [page, md, client.get("/api/scans").text]
    assert not any(KEY in b for b in bodies), "the key never reaches the browser"


def test_errors_are_explained_without_leaking_keys(make_client, mock):
    with make_client() as client:
        scan_id = client.post("/api/scans", json={"target": "example.com"}).json()["id"]
        mock.mode = "401"
        res = client.post(f"/api/scans/{scan_id}/ai", json={})
        assert res.status_code == 502 and "rejected the API key" in res.json()["error"]
        mock.mode = "500"
        res = client.post(f"/api/scans/{scan_id}/ai", json={})
        assert res.status_code == 502
        assert "sk-proj" not in res.text and "sk-…" in res.json()["error"]
        mock.mode = "refusal"
        assert "declined" in client.post(f"/api/scans/{scan_id}/ai", json={}).json()["error"]
        assert client.get(f"/api/scans/{scan_id}").json()["ai"] is None, "nothing saved on failure"


def test_redirects_are_not_followed(make_client, mock):
    with make_client() as client:
        scan_id = client.post("/api/scans", json={"target": "example.com"}).json()["id"]
        mock.mode = "redirect"
        res = client.post(f"/api/scans/{scan_id}/ai", json={})
        assert res.status_code == 502 and "not followed" in res.json()["error"]
        assert mock.redirect_hits == 0, "the key is never sent to a redirect target"


def test_without_a_key_nothing_is_sent(make_client, mock):
    with make_client(key="") as client:
        assert client.get("/api/status").json()["ai"]["configured"] is False
        scan_id = client.post("/api/scans", json={"target": "example.com"}).json()["id"]
        res = client.post(f"/api/scans/{scan_id}/ai", json={})
        assert res.status_code == 503 and res.json()["code"] == "ai_not_configured"
        assert "OPENAI_API_KEY" in res.json()["error"]
        assert client.post("/api/scans/00000000-0000-0000-0000-000000000000/ai", json={}).status_code == 404
    assert mock.calls == []


def test_other_websites_cannot_spend_your_credit(make_client, mock):
    with make_client() as client:
        scan_id = client.post("/api/scans", json={"target": "example.com"}).json()["id"]
        res = client.post(f"/api/scans/{scan_id}/ai", json={}, headers={"Origin": "https://evil.example"})
        assert res.status_code == 403
    assert mock.calls == []


def test_placeholder_keys_count_as_no_key(tmp_path):
    for placeholder in ("sk-...", "your-key-here", "  "):
        assert load_settings({"OPENAI_API_KEY": placeholder}, tmp_path / ".env").openai_api_key == ""
    assert load_settings({"OPENAI_API_KEY": KEY}, tmp_path / ".env").openai_api_key == KEY
