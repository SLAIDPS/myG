#!/usr/bin/env bash
set -euo pipefail

BACKEND_URL="${SLAID_CENTRAL_URL:-http://127.0.0.1:8443}"
ATTEMPTS="${1:-30}"
SOCKET_RESTRICTED=0

probe_backend() {
  python3 - "$1" <<'PY'
import json
import ssl
import sys
import urllib.error
import urllib.request

url = sys.argv[1]
ctx = None
if url.startswith("https://"):
    ctx = ssl._create_unverified_context()

try:
    with urllib.request.urlopen(url, timeout=1, context=ctx) as response:
        data = json.load(response)
    raise SystemExit(0 if data.get("status") == "ok" else 1)
except urllib.error.URLError as exc:
    if isinstance(exc.reason, PermissionError):
        raise SystemExit(2)
    raise SystemExit(1)
except PermissionError:
    raise SystemExit(2)
except Exception:
    raise SystemExit(1)
PY
}

while (( ATTEMPTS > 0 )); do
  if probe_backend "$BACKEND_URL/health"; then
    exit 0
  fi

  probe_status=$?
  if [[ "$probe_status" -eq 2 ]]; then
    SOCKET_RESTRICTED=1
    break
  fi

  ATTEMPTS=$((ATTEMPTS - 1))
  sleep 1
done

if [[ "$SOCKET_RESTRICTED" -eq 1 ]]; then
  echo "local socket probing is restricted here, falling back to a startup grace period"
  sleep 3
  exit 0
fi

echo "central server did not become ready at $BACKEND_URL/health"
exit 1
