#!/usr/bin/env bash
# Runs every test: backend (pytest, including real local TLS servers) and dashboard (Vitest).
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== Backend =="
(cd backend && ../.venv/bin/python -m pytest -q)
echo "== Dashboard =="
(cd frontend && npx vitest run)
