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
export SLAID_API_BASE="${SLAID_API_BASE:-http://127.0.0.1:8000}"
export SLAID_AGENT_NAME="${SLAID_AGENT_NAME:-demo-agent}"
export SLAID_AGENT_HOST="${SLAID_AGENT_HOST:-lab-host}"
export SLAID_AGENT_TOKEN="${SLAID_AGENT_TOKEN:-slaid-demo-token}"
export SLAID_AGENT_MASTER_TOKEN="${SLAID_AGENT_MASTER_TOKEN:-$SLAID_AGENT_TOKEN}"
export SLAID_AGENT_SECRET="${SLAID_AGENT_SECRET:-$SLAID_AGENT_TOKEN}"
export SLAID_AGENT_SAFE_MODE="${SLAID_AGENT_SAFE_MODE:-true}"
export SLAID_AUTH_LOG="${SLAID_AUTH_LOG:-$ROOT_DIR/demo-logs/auth.log}"
export SLAID_SYSLOG_LOG="${SLAID_SYSLOG_LOG:-$ROOT_DIR/demo-logs/syslog}"
export SLAID_AUDIT_LOG="${SLAID_AUDIT_LOG:-$ROOT_DIR/demo-logs/audit.log}"
export SLAID_WEB_LOG="${SLAID_WEB_LOG:-$ROOT_DIR/demo-logs/web.log}"

"$ROOT_DIR/scripts/wait_for_backend.sh"

exec "$ROOT_DIR/backend/venv/bin/python" "$ROOT_DIR/backend/agents/host_agent.py"
