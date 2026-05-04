#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSL_DIR="$ROOT_DIR/central/ssl"
AGENT_DIR="$SSL_DIR/agents"

mkdir -p "$AGENT_DIR"

openssl genrsa -out "$SSL_DIR/ca.key" 4096
openssl req -x509 -new -nodes -key "$SSL_DIR/ca.key" -sha256 -days 3650 \
  -out "$SSL_DIR/ca.crt" -subj "/CN=slaid-ca"

openssl genrsa -out "$SSL_DIR/central.key" 2048
openssl req -new -key "$SSL_DIR/central.key" -out "$SSL_DIR/central.csr" \
  -subj "/CN=central.slaid.local"
openssl x509 -req -in "$SSL_DIR/central.csr" -CA "$SSL_DIR/ca.crt" -CAkey "$SSL_DIR/ca.key" \
  -CAcreateserial -out "$SSL_DIR/central.crt" -days 825 -sha256

for agent_id in agent-001 agent-002; do
  openssl genrsa -out "$AGENT_DIR/${agent_id}.key" 2048
  openssl req -new -key "$AGENT_DIR/${agent_id}.key" -out "$AGENT_DIR/${agent_id}.csr" \
    -subj "/CN=${agent_id}"
  openssl x509 -req -in "$AGENT_DIR/${agent_id}.csr" -CA "$SSL_DIR/ca.crt" -CAkey "$SSL_DIR/ca.key" \
    -CAcreateserial -out "$AGENT_DIR/${agent_id}.crt" -days 825 -sha256
done

echo "mTLS assets generated in $SSL_DIR"
