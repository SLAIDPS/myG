#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
  else
    PYTHON_BIN="python3"
  fi
fi

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: $cmd"
    return 1
  fi
}

check_port_free() {
  local port="$1"
  "$PYTHON_BIN" - "$port" <<'PY'
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket()
sock.settimeout(0.25)
try:
    sock.connect(("127.0.0.1", port))
except PermissionError:
    raise SystemExit(2)
except OSError:
    raise SystemExit(0)
else:
    raise SystemExit(1)
finally:
    sock.close()
PY
}

echo "Running SLAID preflight checks..."

require_cmd "$PYTHON_BIN"
require_cmd node
require_cmd npm

if [[ ! -d "$ROOT_DIR/dashboard/admin/node_modules" ]]; then
  echo "ERROR: missing dashboard/admin/node_modules. Run: cd dashboard/admin && npm install"
  exit 1
fi
if [[ ! -d "$ROOT_DIR/dashboard/security/node_modules" ]]; then
  echo "ERROR: missing dashboard/security/node_modules. Run: cd dashboard/security && npm install"
  exit 1
fi

"$PYTHON_BIN" - <<'PY'
required = [
    "fastapi",
    "uvicorn",
    "motor",
    "pymongo",
    "numpy",
    "sklearn",
    "tensorflow",
    "jwt",
    "bcrypt",
    "yaml",
    "flask",
    "joblib",
]
missing = []
for mod in required:
    try:
        __import__(mod)
    except Exception:
        missing.append(mod)
if missing:
    print("ERROR: missing python modules:", ", ".join(missing))
    raise SystemExit(1)
print("Python modules: OK")
PY

MODEL_DIR="${SLAID_MODEL_DIR:-/home/amare/ai model}"
for f in ae.keras gbm.pkl scaler.pkl encoders.pkl stats.json; do
  if [[ ! -f "$MODEL_DIR/$f" ]]; then
    echo "ERROR: model file missing: $MODEL_DIR/$f"
    exit 1
  fi
done
echo "Model assets: OK ($MODEL_DIR)"

for port in 8443 5174 5175; do
  if check_port_free "$port"; then
    :
  else
    status=$?
    if [[ "$status" -eq 2 ]]; then
      echo "WARN: socket probing is restricted for port $port. Skipping this check."
      continue
    fi
    echo "ERROR: port $port is already in use."
    exit 1
  fi
done
echo "Port checks: OK"

echo "Preflight passed."
