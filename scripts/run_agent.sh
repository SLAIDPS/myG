#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR/agent"

export PYTHONUNBUFFERED=1
export SLAID_CENTRAL_URL="${SLAID_CENTRAL_URL:-http://127.0.0.1:8443}"
export SLAID_MODEL_DIR="${SLAID_MODEL_DIR:-$ROOT_DIR/ai model}"
export SLAID_STATE_PATH="${SLAID_STATE_PATH:-$ROOT_DIR/agent/.runtime/state.json}"
USE_DEMO_LOGS="${SLAID_USE_DEMO_LOGS:-true}"

python_works() {
  local candidate="$1"
  [[ -n "$candidate" ]] && command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys' >/dev/null 2>&1
}

pick_first_readable() {
  for path in "$@"; do
    if [[ -r "$path" ]]; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  return 1
}

if [[ "$USE_DEMO_LOGS" == "true" ]]; then
  export SLAID_AUDIT_LOG="${SLAID_AUDIT_LOG:-$(pick_first_readable "$ROOT_DIR/demo-logs/audit.log" /var/log/audit/audit.log || true)}"
  export SLAID_AUTH_LOG="${SLAID_AUTH_LOG:-$(pick_first_readable "$ROOT_DIR/demo-logs/auth.log" /var/log/auth.log /var/log/secure || true)}"
  export SLAID_SYSLOG_LOG="${SLAID_SYSLOG_LOG:-$(pick_first_readable "$ROOT_DIR/demo-logs/syslog" /var/log/syslog /var/log/messages || true)}"
  export SLAID_WEB_LOG="${SLAID_WEB_LOG:-$(pick_first_readable "$ROOT_DIR/demo-logs/web.log" /var/log/apache2/access.log /var/log/httpd/access_log /var/log/nginx/access.log || true)}"
else
  export SLAID_AUDIT_LOG="${SLAID_AUDIT_LOG:-$(pick_first_readable /var/log/audit/audit.log || true)}"
  export SLAID_AUTH_LOG="${SLAID_AUTH_LOG:-$(pick_first_readable /var/log/auth.log /var/log/secure || true)}"
  export SLAID_SYSLOG_LOG="${SLAID_SYSLOG_LOG:-$(pick_first_readable /var/log/syslog /var/log/messages || true)}"
  export SLAID_WEB_LOG="${SLAID_WEB_LOG:-$(pick_first_readable /var/log/apache2/access.log /var/log/httpd/access_log /var/log/nginx/access.log || true)}"
fi

echo "Using log sources:"
echo "  AUDIT  ${SLAID_AUDIT_LOG:-not found}"
echo "  AUTH   ${SLAID_AUTH_LOG:-not found}"
echo "  SYSLOG ${SLAID_SYSLOG_LOG:-not found}"
echo "  WEB    ${SLAID_WEB_LOG:-not found}"

if [[ -z "${SLAID_AUDIT_LOG}" && -z "${SLAID_AUTH_LOG}" && -z "${SLAID_SYSLOG_LOG}" && -z "${SLAID_WEB_LOG}" ]]; then
  echo "No readable log sources were found."
  echo "Set SLAID_*_LOG env vars explicitly."
  exit 1
fi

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

"$ROOT_DIR/scripts/wait_for_backend.sh"
exec "$PYTHON_BIN" agent.py
