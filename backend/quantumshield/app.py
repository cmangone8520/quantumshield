"""QuantumShield API and dashboard server."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import reports
from .ai import AIError, AINotConfigured, OpenAIClient, generate_overview, redact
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


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=300)


def create_app(settings: Settings | None = None, *, store: Store | None = None,
               resolve: Callable[[Target], Awaitable[ResolvedTarget]] = resolve_target,
               scan: Callable[[ResolvedTarget], Awaitable[dict]] | None = None,
               openssl: OpenSSL | None = None, ai: OpenAIClient | None = None) -> FastAPI:
    settings = settings or load_settings()
    openssl = openssl or OpenSSL(settings.openssl_path)
    store = store or Store(settings.data_dir)
    scan = scan or (lambda t: run_scan(t, openssl, timeout=settings.handshake_timeout))
    ai = ai or OpenAIClient(settings.openai_api_key, settings.openai_base_url, settings.openai_model)
    running: set[str] = set()
    explaining: set[str] = set()

    app = FastAPI(title="QuantumShield", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Only answer requests addressed to this machine by name (blocks DNS rebinding), and only accept changes
        # from this app's own pages, so other websites can't start scans or delete them through your browser.
        if request.headers.get("host", "") not in settings.allowed_hosts:
            return _secure(JSONResponse({"error": "Unexpected host"}, status_code=421))
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if origin is not None and origin not in settings.allowed_origins:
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
                                       "assessment")} | {"ai": record.get("ai"), "previous": store.previous(record)}

    @app.get("/api/status")
    def status():
        return {"openssl": openssl.version_text, "post_quantum_tests": openssl.supports_pq,
                "ai": {"configured": ai.configured, "model": ai.model}}

    @app.get("/api/scans")
    def list_scans():
        return {"scans": store.list()}

    @app.post("/api/scans")
    async def create_scan(body: ScanRequest):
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
            raise HTTPException(422, str(e)) from None
        finally:
            running.discard(key)
        return view(store.add(raw, assess(raw)))

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str):
        return view(find(scan_id))

    @app.post("/api/scans/{scan_id}/ai")
    async def ai_overview(scan_id: str):
        """Writes (or rewrites) the AI overview of this scan's post-quantum readiness."""
        record = find(scan_id)
        if not ai.configured:
            raise AINotConfigured()
        if scan_id in explaining:
            raise HTTPException(409, "An AI overview of this scan is already being written")
        explaining.add(scan_id)
        try:
            overview = await generate_overview(ai, record)
        finally:
            explaining.discard(scan_id)
        saved = store.set_ai(scan_id, {**overview, "model": ai.model,
                                       "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        if saved is None:
            raise HTTPException(404, "Scan not found")
        return view(saved)

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str):
        find(scan_id)
        store.delete(scan_id)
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
        return Response(body, media_type=media, headers={
            "Content-Disposition": f'attachment; filename="{reports.filename(record, fmt)}"',
            "Content-Security-Policy": REPORT_CSP,
        })

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    def api_not_found(rest: str):
        raise HTTPException(404, "Not found")

    _mount_frontend(app, settings.static_dir)
    app.state.store = store
    app.state.openssl_version = openssl.version_text
    app.state.post_quantum = openssl.supports_pq
    return app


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
