#!/usr/bin/env bash
# Installs QuantumShield: Python environment, backend packages, dashboard packages, and builds the dashboard.
set -euo pipefail
cd "$(dirname "$0")/.."

# ---------- Python 3.11+ ----------
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for candidate in python3.14 python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
      PY="$candidate"; break
    fi
  done
fi
[ -n "$PY" ] || { echo "Python 3.11 or later is required (set PYTHON=/path/to/python3)." >&2; exit 1; }
echo "Using $($PY --version)"

# ---------- OpenSSL 3.5+ (for post-quantum tests) ----------
OPENSSL_BIN="${OPENSSL_PATH:-$(command -v openssl || true)}"
version_ok() { "$1" version 2>/dev/null | awk '/^OpenSSL/ { split($2, v, "."); exit !(v[1] > 3 || (v[1] == 3 && v[2] >= 5)) } END { if (NR == 0) exit 1 }'; }
if [ -z "$OPENSSL_BIN" ] || ! version_ok "$OPENSSL_BIN"; then
  for candidate in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    if [ -x "$candidate" ] && version_ok "$candidate"; then OPENSSL_BIN="$candidate"; break; fi
  done
fi
if [ -n "$OPENSSL_BIN" ] && version_ok "$OPENSSL_BIN"; then
  echo "Using $("$OPENSSL_BIN" version) at $OPENSSL_BIN"
  if [ "$OPENSSL_BIN" != "$(command -v openssl || true)" ] && ! grep -qs '^OPENSSL_PATH=' .env; then
    echo "OPENSSL_PATH=$OPENSSL_BIN" >> .env
    echo "Saved OPENSSL_PATH in .env"
  fi
else
  echo "WARNING: OpenSSL 3.5 or later wasn't found. Scans will work, but post-quantum key exchange can't be tested." >&2
  echo "         Install it (macOS: brew install openssl@3) and run this script again." >&2
fi

# ---------- Backend ----------
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
# The exact tested versions (constraints.txt), as ready-made packages rather than compiled ones (cryptography needs Rust to build from source).
.venv/bin/python -m pip install --quiet --prefer-binary -r backend/requirements-dev.txt -c backend/constraints.txt
echo "Backend packages installed in .venv"

# ---------- Dashboard ----------
command -v npm >/dev/null || { echo "Node.js 22.12 or later (with npm) is required to build the dashboard." >&2; exit 1; }
(cd frontend && npm ci --no-audit --no-fund --loglevel=error && npm run build --silent)
echo
echo "Installed. Start QuantumShield with: ./scripts/start.sh"
