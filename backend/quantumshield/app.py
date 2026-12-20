"""QuantumShield API and dashboard server."""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import integrity, reports
from .ai import AIError, AINotConfigured, OpenAIClient, generate_overview, overview_payload, redact
from .audit import AuditLog, key_hint
from .assessment import assess
from .config import Settings, load_settings
from .openssl import OpenSSL
from .scanner import ScanError, run_scan
from .store import Store
from .target import ResolvedTarget, Target, TargetError, parse_target, resolve_target

MAX_BODY = 16 * 1024
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
# Exported HTML reports have inline styles and no scripts at all.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"


CLIENT_RE = re.compile(r"^[\w .,&()'/-]{1,80}$")


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=300)
    client: str | None = Field(default=None, max_length=80)  # optional client or engagement tag


def create_app(settings: Settings | None = None, *, store: Store | None = None,
               resolve: Callable[[Target], Awaitable[ResolvedTarget]] = resolve_target,
               scan: Callable[[ResolvedTarget], Awaitable[dict]] | None = None,
               openssl: OpenSSL | None = None, ai: OpenAIClient | None = None,
               audit: AuditLog | None = None, check_integrity: bool = True) -> FastAPI:
    settings = settings or load_settings()
    # Check the OpenSSL program against the install record before running it at all: a binary that changed since
    # install isn't run (it would run with your rights), and scans stay off until ./scripts/install.sh is rerun.
    facts, integrity_warnings = (integrity.check(settings, openssl.path if openssl else None) if check_integrity
                                 else ({}, []))
    if facts.get("openssl_changed") and openssl is None and scan is None:
        openssl = _BlockedOpenSSL(facts.get("openssl_path") or "openssl")

        async def scan(_target):
            raise ScanError("Scans are off: the OpenSSL program changed since install. See the security warning.")
    openssl = openssl or OpenSSL(settings.openssl_path)
    store = store or Store(settings.data_dir, retention_days=settings.retention_days)
    scan = scan or (lambda t: run_scan(t, openssl, timeout=settings.handshake_timeout))
    ai = ai or OpenAIClient(settings.openai_api_key, settings.openai_base_url, settings.openai_model,
                            blocked=settings.ai_blocked)
    audit = audit or AuditLog(settings.data_dir / "audit.log")
    running: set[str] = set()
    explaining: set[str] = set()

    warnings = [*settings.warnings, *integrity_warnings]
    if getattr(store, "key_source", "") == "file":
        warnings.append("Saved scans are encrypted with a key kept beside them in the data folder, because no "
                        "keychain is available. A copy of the whole folder can be decrypted.")
    audit.write("startup", **facts, openssl_version=openssl.version_text, ai_host=ai.host,
                ai_model=ai.model, ai_configured=ai.configured, ai_key=key_hint(settings.openai_api_key),
                ai_key_source=settings.openai_key_source, data_key_source=getattr(store, "key_source", None),
                retention_days=settings.retention_days, migrated_scans=getattr(store, "migrated", 0),
                purged_scans=getattr(store, "purged", 0), warnings=warnings)

    app = FastAPI(title="QuantumShield", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Only answer requests addressed to this machine by name (blocks DNS rebinding), and only accept changes
        # from this app's own pages, so other websites can't start scans or delete them through your browser.
        started = time.monotonic()
        if request.headers.get("host", "") not in settings.allowed_hosts:
            audit.write("blocked", reason="unexpected host", host=request.headers.get("host", "")[:200],
                        method=request.method, path=request.url.path[:300])
            return _secure(JSONResponse({"error": "Unexpected host"}, status_code=421))
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin is not None and origin not in settings.allowed_origins:
                audit.write("blocked", reason="cross-origin", origin=origin[:200], method=request.method,
                            path=request.url.path[:300])
                return _secure(JSONResponse({"error": "Cross-origin requests are not allowed"}, status_code=403))
            if request.method == "POST":
                if not request.headers.get("content-type", "").startswith("application/json"):
                    return _secure(JSONResponse({"error": "Send JSON with Content-Type: application/json"}, status_code=415))
                length = request.headers.get("content-length")
                if length is None or not length.isdigit():
                    return _secure(JSONResponse({"error": "Content-Length is required"}, status_code=411))
                if int(length) > MAX_BODY:
                    return _secure(JSONResponse({"error": "Request is too large"}, status_code=413))
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
            audit.write("http", method=request.method, path=request.url.path[:300], status=response.status_code,
                        ms=round((time.monotonic() - started) * 1000))
        return _secure(response)

    @app.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    @app.exception_handler(AINotConfigured)
    async def ai_not_configured(_request: Request, exc: AINotConfigured):
        return JSONResponse({"error": str(exc), "code": "ai_not_configured"}, status_code=503)

    @app.exception_handler(AIError)
    async def ai_error(_request: Request, exc: AIError):
        message = ("OpenAI rejected the API key. Check OPENAI_API_KEY in .env." if exc.status == 401
                   else f"OpenAI rate limit or quota reached: {exc}" if exc.status == 429 else str(exc))
        return JSONResponse({"error": redact(message), "code": "ai_error"}, status_code=502)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, _exc: RequestValidationError):
        return JSONResponse({"error": "Send a JSON object like {\"target\": \"example.com\"}"}, status_code=400)

    def find(scan_id: str) -> dict:
        record = store.get(scan_id) if UUID_RE.match(scan_id) else None
        if not record:
            raise HTTPException(404, "Scan not found")
        return record

    def view(record: dict) -> dict:
        """The dashboard gets the assessment, not the raw handshake output."""
        return {k: record[k] for k in ("id", "created_at", "target", "duration_ms", "handshakes", "openssl_version",
                                       "assessment")} | {"ai": record.get("ai"), "client": record.get("client"),
                                                         "previous": store.previous(record)}

    @app.get("/api/status")
    def status():
        return {"openssl": openssl.version_text, "post_quantum_tests": openssl.supports_pq,
                "ai": {"configured": ai.configured, "model": ai.model, "host": ai.host,
                       "key": key_hint(ai.api_key), "key_source": settings.openai_key_source,
                       "blocked": ai.blocked, "used_today": store.ai_used_today(),
                       "daily_limit": settings.ai_daily_limit, "redact_hosts": settings.ai_redact_hosts},
                "security": {"commit": (facts.get("commit") or "")[:12] or None,
                             "data_encryption": getattr(store, "key_source", None),
                             "retention_days": settings.retention_days},
                "warnings": warnings}

    @app.get("/api/scans")
    def list_scans(client: str | None = None):
        return {"scans": store.list(client=client[:80] if client else None)}

    @app.post("/api/scans")
    async def create_scan(body: ScanRequest):
        client = " ".join((body.client or "").split()) or None
        if client and not CLIENT_RE.match(client):
            raise HTTPException(422, "Client names can use letters, digits, spaces and . , & ( ) ' / -")
        try:
            target = parse_target(body.target)
        except TargetError as e:
            raise HTTPException(422, str(e)) from None
        key = f"{target.host}:{target.port}"
        if key in running:
            raise HTTPException(409, f"{target.host} is already being scanned")
        if len(running) >= settings.max_parallel_scans:
            raise HTTPException(429, "Two scans are already running. Try again in a few seconds.")
        running.add(key)
        try:
            resolved = await resolve(target)
            raw = await scan(resolved)
        except (TargetError, ScanError) as e:
            audit.write("scan.failed", host=target.host, port=target.port, error=str(e)[:300])
            raise HTTPException(422, str(e)) from None
        finally:
            running.discard(key)
        record = store.add(raw, assess(raw), client=client)
        a = record["assessment"]
        audit.write("scan", id=record["id"], host=target.host, port=target.port,
                    address=record["target"].get("address"), client=client, grade=a["grade"], score=a["score"])
        return view(record)

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str):
        return view(find(scan_id))

    @app.post("/api/scans/{scan_id}/ai")
    async def ai_overview(scan_id: str):
        """Writes (or rewrites) the AI overview of this scan's post-quantum readiness."""
        record = find(scan_id)
        if not ai.configured:
            raise AINotConfigured(ai.blocked)
        if scan_id in explaining:
            raise HTTPException(409, "An AI overview of this scan is already being written")
        if not store.ai_reserve(settings.ai_daily_limit):
            audit.write("ai.limit", id=scan_id, daily_limit=settings.ai_daily_limit)
            raise HTTPException(429, f"Today's limit of {settings.ai_daily_limit} AI overviews is reached. "
                                     "Raise AI_DAILY_LIMIT in .env if you need more.")
        explaining.add(scan_id)
        started = time.monotonic()
        audit.write("ai.request", id=scan_id, host=record["target"]["host"], to=ai.host, model=ai.model,
                    key=key_hint(ai.api_key), bytes=len(overview_payload(record, settings.ai_redact_hosts).encode()),
                    redacted_hostnames=settings.ai_redact_hosts)
        try:
            overview = await generate_overview(ai, record, settings.ai_redact_hosts)
        except AIError as e:
            audit.write("ai.error", id=scan_id, status=e.status, error=redact(e)[:300])
            raise
        finally:
            explaining.discard(scan_id)
        audit.write("ai.response", id=scan_id, ms=round((time.monotonic() - started) * 1000))
        saved = store.set_ai(scan_id, {**overview, "model": ai.model,
                                       "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        if saved is None:
            raise HTTPException(404, "Scan not found")
        return view(saved)

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str):
        record = find(scan_id)
        store.delete(scan_id)
        audit.write("scan.delete", id=scan_id, host=record["target"]["host"])
        return {"deleted": True}

    @app.get("/api/scans/{scan_id}/report.{fmt}")
    def report(scan_id: str, fmt: str):
        record = find(scan_id)
        if fmt == "json":
            body, media = reports.to_json(record), "application/json"
        elif fmt == "md":
            body, media = reports.to_markdown(record), "text/markdown; charset=utf-8"
        elif fmt == "html":
            body, media = reports.to_html(record), "text/html; charset=utf-8"
        else:
            raise HTTPException(404, "Reports are available as json, md or html")
        audit.write("report.export", id=scan_id, host=record["target"]["host"], format=fmt)
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{reports.filename(record, fmt)}"',
            "Content-Security-Policy": REPORT_CSP,
        })

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def api_not_found(rest: str):
        raise HTTPException(404, "Not found")

    _mount_frontend(app, settings.static_dir)
    app.state.store = store
    app.state.audit = audit
    app.state.warnings = warnings
    app.state.openssl_version = openssl.version_text
    app.state.post_quantum = openssl.supports_pq
    return app


class _BlockedOpenSSL:
    """Stands in for an OpenSSL program that failed the integrity check; it is never executed."""
    version_text = "blocked (changed since install)"
    supports_pq = False

    def __init__(self, path: str):
        self.path = path


def _secure(response: Response) -> Response:
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


def _mount_frontend(app: FastAPI, dist: Path) -> None:
    index = dist / "index.html"
    if index.is_file():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            # Files at the top of dist (favicon) are served as-is; everything else gets the app page.
            candidate = (dist / path).resolve()
            if path and candidate.parent == dist.resolve() and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(index, headers={"Cache-Control": "no-cache"})
    else:
        @app.get("/{path:path}", include_in_schema=False)
        def not_built(path: str):
            return HTMLResponse("<h1>QuantumShield</h1><p>The dashboard hasn’t been built yet. Run "
                                "<code>./scripts/build.sh</code> and restart.</p>", status_code=503)
