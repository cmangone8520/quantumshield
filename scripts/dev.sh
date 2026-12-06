#!/usr/bin/env bash
# Development: API on :5220 with auto-reload, dashboard with hot reload on http://localhost:5173.
set -euo pipefail
cd "$(dirname "$0")/.."
export QS_DEV=1   # lets the API accept requests from the Vite dev server
(cd backend && exec ../.venv/bin/python -m uvicorn quantumshield.app:create_app --factory --host 127.0.0.1 --port "${PORT:-5220}" --reload) &
API=$!
trap 'kill $API 2>/dev/null' EXIT
cd frontend && npm run dev
