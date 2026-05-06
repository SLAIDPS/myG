#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PYTHONUNBUFFERED=1
export SLAID_CENTRAL_HOST="${SLAID_CENTRAL_HOST:-0.0.0.0}"
export SLAID_CENTRAL_PORT="${SLAID_CENTRAL_PORT:-8443}"
export SLAID_MONGO_URI="${SLAID_MONGO_URI:-mongodb://127.0.0.1:27017}"
export SLAID_MONGO_DB="${SLAID_MONGO_DB:-slaid}"
export SLAID_ALLOW_MEMORY_STORE="${SLAID_ALLOW_MEMORY_STORE:-true}"
export SLAID_MODEL_DIR="${SLAID_MODEL_DIR:-$ROOT_DIR/ai model}"
export SLAID_REQUIRE_CLIENT_CERT="${SLAID_REQUIRE_CLIENT_CERT:-false}"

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

PORT_DISPLAY="${SLAID_CENTRAL_PORT}"
probe_status=1
if "$PYTHON_BIN" -c 'import os, socket, sys
port = int(os.environ.get("SLAID_CENTRAL_PORT", "8443"))
try:
    sock = socket.socket()
    sock.settimeout(0.25)
    sock.connect(("127.0.0.1", port))
except PermissionError:
    sys.exit(2)
except OSError:
    sys.exit(1)
else:
    sys.exit(0)
finally:
    try:
        sock.close()
    except Exception:
        pass'; then
  echo "central server already running on http://localhost:${PORT_DISPLAY}"
  exit 0
fi
probe_status=$?
if [[ "$probe_status" -eq 2 ]]; then
  echo "local socket probing is restricted here, starting central server without preflight port check"
fi

exec "$PYTHON_BIN" -m central.main
