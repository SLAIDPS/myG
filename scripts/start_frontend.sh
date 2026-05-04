#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Starting admin dashboard on :5174 and security dashboard on :5175"
"$ROOT_DIR/scripts/start_admin_dashboard.sh" &
ADMIN_PID=$!
"$ROOT_DIR/scripts/start_security_dashboard.sh" &
SECURITY_PID=$!

cleanup() {
  for pid in "$ADMIN_PID" "$SECURITY_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}

trap cleanup EXIT INT TERM
wait "$ADMIN_PID" "$SECURITY_PID"
