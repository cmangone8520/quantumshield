#!/usr/bin/env bash
# Rebuilds the dashboard after changes to frontend/.
set -euo pipefail
cd "$(dirname "$0")/../frontend"
npm run build
