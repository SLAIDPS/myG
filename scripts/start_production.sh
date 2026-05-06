#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

python_works() {
  local candidate="$1"
  [[ -n "$candidate" ]] && command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys' >/dev/null 2>&1
}

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -n "$PYTHON_BIN" ]]; then
  if ! python_works "$PYTHON_BIN"; then
    echo "ERROR: configured PYTHON_BIN is not usable: $PYTHON_BIN"
    exit 1
  fi
elif [[ -x "$ROOT_DIR/.venv/bin/python" ]] && python_works "$ROOT_DIR/.venv/bin/python"; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
else
  PYTHON_BIN="python3"
fi

export SLAID_HMAC_SECRET="${SLAID_HMAC_SECRET:-SLAID-PROD-$(openssl rand -hex 16)}"
export SLAID_JWT_SECRET="${SLAID_JWT_SECRET:-SLAID-PROD-$(openssl rand -hex 16)}"
export SLAID_EXECUTOR_HMAC_SECRET="${SLAID_EXECUTOR_HMAC_SECRET:-SLAID-EXEC-$(openssl rand -hex 16)}"
export SLAID_ALLOW_MEMORY_STORE="${SLAID_ALLOW_MEMORY_STORE:-false}"
export SLAID_CENTRAL_LOG_LEVEL="${SLAID_CENTRAL_LOG_LEVEL:-INFO}"
export SLAID_CENTRAL_HOST="${SLAID_CENTRAL_HOST:-0.0.0.0}"
export SLAID_CENTRAL_PORT="${SLAID_CENTRAL_PORT:-8443}"
export SLAID_MODEL_DIR="${SLAID_MODEL_DIR:-$ROOT_DIR/ai model}"

echo "--------------------------------------------------"
echo " SLAIDPS - Production Launch"
echo "--------------------------------------------------"
echo "HMAC Secret Generated: $SLAID_HMAC_SECRET"
echo "JWT Secret Generated:  $SLAID_JWT_SECRET"
echo "--------------------------------------------------"

# 1. Check for MongoDB
if ! pgrep -x "mongod" > /dev/null; then
    echo "ERROR: MongoDB (mongod) is not running!"
    echo "Please start MongoDB before running in production mode."
    exit 1
fi

# 2. Start Central Server in background
echo "Starting Central Server..."
"$PYTHON_BIN" -m central.main > "$ROOT_DIR/central.log" 2>&1 &
CENTRAL_PID=$!

# 3. Start Executor in background
echo "Starting Executor..."
export SLAID_EXECUTOR_SAFE_MODE="true" # Keeping safe mode for safety; user can flip to false
"$PYTHON_BIN" executor/executor.py > "$ROOT_DIR/executor.log" 2>&1 &
EXEC_PID=$!

echo "System PIDs: Central ($CENTRAL_PID), Executor ($EXEC_PID)"
echo "Logs: central.log, executor.log"
echo "Health: http://localhost:${SLAID_CENTRAL_PORT}/api/v1/health"
echo "--------------------------------------------------"
