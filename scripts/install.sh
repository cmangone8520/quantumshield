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
# The exact tested versions, each checked against its SHA-256 (requirements-lock.txt), so a package that was swapped
# or altered on the way is refused. Ready-made packages are preferred (cryptography needs Rust to build from source).
.venv/bin/python -m pip install --quiet --require-hashes --prefer-binary -r backend/requirements-lock.txt
echo "Backend packages installed in .venv (every file checked against its hash)"

# ---------- Dashboard ----------
command -v npm >/dev/null || { echo "Node.js 22.12 or later (with npm) is required to build the dashboard." >&2; exit 1; }
# --ignore-scripts (also set in frontend/.npmrc): dependencies' install scripts never run. Registry signatures are
# verified before the build, which is the first time any dependency code runs.
(cd frontend && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)
if ! (cd frontend && npm audit signatures --prefer-online --loglevel=error >/dev/null 2>&1); then
  echo "npm couldn't verify the registry signatures of every dashboard package, so the dashboard wasn't built." >&2
  echo "See which with: (cd frontend && npm audit signatures)" >&2
  exit 1
fi
(cd frontend && npm run build --silent)
echo "Dashboard packages verified and built"

# ---------- Integrity record (code commit and OpenSSL hash, checked at every start) ----------
(cd backend && ../.venv/bin/python -m quantumshield.integrity record)

# ---------- Secrets ----------
if grep -qsE '^[[:space:]]*OPENAI_API_KEY[[:space:]]*=[[:space:]]*[^[:space:]]' .env; then
  echo
  echo "NOTE: your OpenAI key is in .env, where any program you run can read it."
  echo "      Move it to the keychain with: ./scripts/set-key.sh"
fi
echo
echo "Installed. Start QuantumShield with: ./scripts/start.sh"
