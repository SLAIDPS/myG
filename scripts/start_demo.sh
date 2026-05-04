#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND_PID=""
FRONTEND_PID=""
AGENT_PID=""

cleanup() {
  for pid in "$AGENT_PID" "$FRONTEND_PID" "$BACKEND_PID"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
}

trap cleanup EXIT INT TERM

echo "Starting SLAIDPS demo from $ROOT_DIR"

"$ROOT_DIR/scripts/start_backend.sh" &
BACKEND_PID=$!
"$ROOT_DIR/scripts/wait_for_backend.sh"

"$ROOT_DIR/scripts/start_frontend.sh" &
FRONTEND_PID=$!
sleep 2

"$ROOT_DIR/scripts/run_demo_agent.sh" &
AGENT_PID=$!

echo
echo "SLAIDPS demo is running"
echo "Backend:  http://127.0.0.1:8000/docs"
echo "Frontend: http://127.0.0.1:5173"
echo
echo "Press Ctrl+C to stop all demo processes."

wait "$BACKEND_PID" "$FRONTEND_PID" "$AGENT_PID"
