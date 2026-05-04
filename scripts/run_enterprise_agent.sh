#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR/backend"

if [[ -f "$ROOT_DIR/agent.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT_DIR/agent.env"
  set +a
fi

if [[ ! -x "$ROOT_DIR/backend/venv/bin/python" ]]; then
  echo "backend virtualenv not found at backend/venv"
  exit 1
fi

export PYTHONUNBUFFERED=1
export SLAID_CONTROL_PLANE_BASE="${SLAID_CONTROL_PLANE_BASE:-http://127.0.0.1:8000}"
export SLAID_COLLECTOR_ID="${SLAID_COLLECTOR_ID:-main-campus-collector}"
export SLAID_CAMPUS_ID="${SLAID_CAMPUS_ID:-main-campus}"
export SLAID_ORGANIZATION_ID="${SLAID_ORGANIZATION_ID:-default-org}"

exec "$ROOT_DIR/backend/venv/bin/python" "$ROOT_DIR/backend/agents/linux_enterprise_agent.py"
