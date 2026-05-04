#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR/dashboard/admin"
export VITE_API_TARGET="${VITE_API_TARGET:-http://127.0.0.1:8443}"
export VITE_WS_TARGET="${VITE_WS_TARGET:-ws://127.0.0.1:8443}"

if [[ ! -d node_modules ]]; then
  echo "dashboard/admin dependencies are not installed. Run: cd dashboard/admin && npm install"
  exit 1
fi

exec npm run dev -- --host 0.0.0.0 --port 5174 --strictPort
