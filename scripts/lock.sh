#!/usr/bin/env bash
# Regenerates backend/requirements-lock.txt (exact versions + SHA-256 hashes) from backend/constraints.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=python3; [ -x .venv/bin/python ] && PY=.venv/bin/python
"$PY" scripts/lock_hashes.py
