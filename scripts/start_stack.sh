#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CENTRAL_PID=""
ADMIN_PID=""
SECURITY_PID=""
AGENT_PID=""

cleanup() {
  for pid in "$AGENT_PID" "$SECURITY_PID" "$ADMIN_PID" "$CENTRAL_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}

trap cleanup EXIT INT TERM

export SLAID_CENTRAL_URL="${SLAID_CENTRAL_URL:-http://127.0.0.1:8443}"

echo "Starting new SLAID architecture from $ROOT_DIR"
echo "Central: $SLAID_CENTRAL_URL"

if [[ "${SLAID_SKIP_PREFLIGHT:-false}" != "true" ]]; then
  "$ROOT_DIR/scripts/preflight.sh"
fi

"$ROOT_DIR/scripts/start_backend.sh" &
CENTRAL_PID=$!
"$ROOT_DIR/scripts/wait_for_backend.sh"

"$ROOT_DIR/scripts/start_admin_dashboard.sh" &
ADMIN_PID=$!
"$ROOT_DIR/scripts/start_security_dashboard.sh" &
SECURITY_PID=$!
sleep 2

"$ROOT_DIR/scripts/run_agent.sh" &
AGENT_PID=$!

echo
echo "Admin dashboard:    http://127.0.0.1:5174"
echo "Security dashboard: http://127.0.0.1:5175"
echo "Central API:        ${SLAID_CENTRAL_URL}"
echo "Press Ctrl+C to stop."

wait "$CENTRAL_PID" "$ADMIN_PID" "$SECURITY_PID" "$AGENT_PID"
