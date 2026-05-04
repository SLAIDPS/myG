#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STACK_PID=""
INJECTOR_PID=""
INTERVAL="${SLAID_DEMO_INTERVAL:-5}"

cleanup() {
  for pid in "$INJECTOR_PID" "$STACK_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
}

trap cleanup EXIT INT TERM

echo "Starting SLAID live demo from $ROOT_DIR"
echo "Demo events will be appended every ${INTERVAL}s"

"$ROOT_DIR/scripts/start_stack.sh" &
STACK_PID=$!

(
  sleep 3
  while kill -0 "$STACK_PID" 2>/dev/null; do
    "$ROOT_DIR/scripts/append_demo_events.sh"
    sleep "$INTERVAL"
  done
) &
INJECTOR_PID=$!

echo
echo "Live demo is running"
echo "Admin dashboard:    http://127.0.0.1:5174"
echo "Security dashboard: http://127.0.0.1:5175"
echo "Central API:        http://127.0.0.1:8443"
echo
echo "Press Ctrl+C to stop all processes."

wait "$STACK_PID"
