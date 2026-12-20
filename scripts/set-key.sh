#!/usr/bin/env bash
# Stores your OpenAI API key in the keychain (macOS Keychain, or the Secret Service on Linux) instead of .env,
# then offers to remove it from .env. The key is typed without being shown and never appears on a command line.
#   ./scripts/set-key.sh            store or replace the key
#   ./scripts/set-key.sh --remove   delete it from the keychain
set -euo pipefail
cd "$(dirname "$0")/.."
[ -x .venv/bin/python ] || { echo "Run ./scripts/install.sh first." >&2; exit 1; }
ks() { (cd backend && ../.venv/bin/python -m quantumshield.keystore "$@"); }

if [ "${1:-}" = "--remove" ]; then
  ks delete OPENAI_API_KEY
  exit 0
fi

# Matches the line the app reads, including spaces around the name or the "=".
KEY_LINE='^[[:space:]]*OPENAI_API_KEY[[:space:]]*='

if grep -qsE "${KEY_LINE}[[:space:]]*[^[:space:]]" .env && [ -t 0 ]; then
  read -r -p "Move the key that is in .env to the keychain? [Y/n] " move
  if [[ ! "$move" =~ ^[Nn] ]]; then
    key=$(grep -E "$KEY_LINE" .env | tail -1 | cut -d= -f2- | tr -d "\"' \t")
  fi
fi
if [ -z "${key:-}" ]; then
  read -r -s -p "OpenAI API key (input hidden): " key; echo
fi
[ -n "$key" ] || { echo "No key entered." >&2; exit 1; }

printf '%s\n' "$key" | ks set OPENAI_API_KEY
unset key

if grep -qsE "$KEY_LINE" .env; then
  if [ -t 0 ]; then read -r -p "Remove OPENAI_API_KEY from .env now? [Y/n] " rm_it; else rm_it=n; fi
  if [[ ! "${rm_it:-}" =~ ^[Nn] ]]; then
    tmp=$(mktemp .env.XXXXXX); chmod 600 "$tmp"
    grep -vE "$KEY_LINE" .env > "$tmp" || true
    mv "$tmp" .env
    echo "Removed it from .env."
  fi
fi
echo "Restart QuantumShield to use the key from the keychain."
