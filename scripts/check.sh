#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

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

echo "[check] shell scripts"
bash -n "$ROOT_DIR"/scripts/*.sh

echo
echo "[check] python compile"
mapfile -t py_files < <(find "$ROOT_DIR/central" "$ROOT_DIR/agent" "$ROOT_DIR/executor" -type f -name '*.py' | sort)
"$PYTHON_BIN" -m py_compile "${py_files[@]}"

echo
echo "[check] admin dashboard build"
(
  cd "$ROOT_DIR/dashboard/admin"
  npm run build
)

echo
echo "[check] security dashboard build"
(
  cd "$ROOT_DIR/dashboard/security"
  npm run build
)

echo
echo "[check] compose config"
if command -v docker >/dev/null 2>&1; then
  (
    cd "$ROOT_DIR"
    docker compose config >/dev/null
  )
else
  echo "docker not available, skipping compose validation"
fi

echo
echo "[check] done"
