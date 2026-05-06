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
sock = None
try:
    sock = socket.socket()
    sock.settimeout(0.25)
    sock.connect(("127.0.0.1", port))
except PermissionError:
    raise SystemExit(2)
except OSError:
    raise SystemExit(0)
else:
    raise SystemExit(1)
finally:
    if sock is not None:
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
import os

allow_memory_store = os.environ.get("SLAID_ALLOW_MEMORY_STORE", "true").lower() == "true"

required = [
    "fastapi",
    "uvicorn",
    "numpy",
    "jwt",
    "bcrypt",
    "yaml",
]
if not allow_memory_store:
    required.extend(["motor", "pymongo"])

optional = [
    ("motor", "MongoDB persistence disabled unless SLAID_ALLOW_MEMORY_STORE=false and Mongo deps are installed"),
    ("pymongo", "MongoDB persistence disabled unless SLAID_ALLOW_MEMORY_STORE=false and Mongo deps are installed"),
    ("sklearn", "ML model objects will fall back to degraded mode without scikit-learn"),
    ("tensorflow", "autoencoder model will remain disabled without tensorflow"),
    ("joblib", "serialized model fallback loading is limited without joblib"),
]

missing_required = []
for mod in required:
    try:
        __import__(mod)
    except Exception:
        missing_required.append(mod)

if missing_required:
    print("ERROR: missing required python modules:", ", ".join(missing_required))
    raise SystemExit(1)

missing_optional = []
for mod, message in optional:
    try:
        __import__(mod)
    except Exception:
        missing_optional.append((mod, message))

print("Python modules: OK")
if missing_optional:
    print("WARN: optional python modules missing:")
    for mod, message in missing_optional:
        print(f"  - {mod}: {message}")
PY

MODEL_DIR="${SLAID_MODEL_DIR:-$ROOT_DIR/ai model}"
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
