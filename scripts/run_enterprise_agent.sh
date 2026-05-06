#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR/backend"

python_works() {
  local candidate="$1"
  [[ -n "$candidate" ]] && command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys' >/dev/null 2>&1
}

if [[ -f "$ROOT_DIR/agent.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT_DIR/agent.env"
  set +a
fi

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -n "$PYTHON_BIN" ]]; then
  if ! python_works "$PYTHON_BIN"; then
    echo "ERROR: configured PYTHON_BIN is not usable: $PYTHON_BIN"
    exit 1
  fi
elif [[ -x "$ROOT_DIR/backend/venv/bin/python" ]] && python_works "$ROOT_DIR/backend/venv/bin/python"; then
  PYTHON_BIN="$ROOT_DIR/backend/venv/bin/python"
elif [[ -x "$ROOT_DIR/.venv/bin/python" ]] && python_works "$ROOT_DIR/.venv/bin/python"; then
  PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
else
  PYTHON_BIN="python3"
fi

if ! python_works "$PYTHON_BIN"; then
  echo "no usable Python interpreter found for backend/agents/linux_enterprise_agent.py"
  exit 1
fi

export PYTHONUNBUFFERED=1
export SLAID_CONTROL_PLANE_BASE="${SLAID_CONTROL_PLANE_BASE:-http://127.0.0.1:8000}"
export SLAID_COLLECTOR_ID="${SLAID_COLLECTOR_ID:-main-campus-collector}"
export SLAID_CAMPUS_ID="${SLAID_CAMPUS_ID:-main-campus}"
export SLAID_ORGANIZATION_ID="${SLAID_ORGANIZATION_ID:-default-org}"

exec "$PYTHON_BIN" "$ROOT_DIR/backend/agents/linux_enterprise_agent.py"
