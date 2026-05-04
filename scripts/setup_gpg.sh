#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT_FILE="$ROOT_DIR/agent/agent.py"
KEY_DIR="$ROOT_DIR/agent/keys"

mkdir -p "$KEY_DIR"

if ! gpg --list-secret-keys slaid-admin >/dev/null 2>&1; then
  gpg --batch --quick-generate-key "slaid-admin <admin@slaid.local>" rsa4096 sign 2y
fi

gpg --armor --export "slaid-admin" > "$KEY_DIR/admin-public.asc"
gpg --armor --detach-sign --local-user "slaid-admin" "$AGENT_FILE"
mv -f "${AGENT_FILE}.asc" "$ROOT_DIR/agent/agent.py.asc"

echo "GPG public key and detached signature created under agent/"
