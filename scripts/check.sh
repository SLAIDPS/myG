#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[check] shell scripts"
bash -n "$ROOT_DIR"/scripts/*.sh

echo
echo "[check] backend tests"
(
  cd "$ROOT_DIR/backend"
  ./venv/bin/python -m unittest discover -s tests -v
)

echo
echo "[check] frontend tests"
(
  cd "$ROOT_DIR/frontend"
  npm test
)

echo
echo "[check] frontend build"
(
  cd "$ROOT_DIR/frontend"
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
