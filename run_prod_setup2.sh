#!/bin/bash
pkill -f "start_live_demo|start_stack" || true
pkill -f "central.main" || true
sleep 3
export SLAID_ALLOW_MEMORY_STORE="false"
export SLAID_MONGO_URI="mongodb://127.0.0.1:27017"
export SLAID_JWT_SECRET=$(openssl rand -hex 32)
export SLAID_HMAC_SECRET=$(openssl rand -hex 32)
export SLAID_ADMIN_USERNAME="${SLAID_ADMIN_USERNAME:-admin}"
if [ -z "${SLAID_ADMIN_PASSWORD:-}" ]; then
    echo "Set SLAID_ADMIN_PASSWORD before running this script."
    exit 1
fi
LOGIN_PAYLOAD=$(python3 -c 'import json, os; print(json.dumps({"identifier": os.environ["SLAID_ADMIN_USERNAME"], "password": os.environ["SLAID_ADMIN_PASSWORD"]}))')

echo "Starting Live Demo to MongoDB..."
rm -f stack_output.log
./scripts/start_live_demo.sh > stack_output.log 2>&1 &
sleep 15

TOKEN=$(curl -s http://127.0.0.1:8443/api/v1/auth/login -X POST -H "Content-Type: application/json" -d "$LOGIN_PAYLOAD" | python3 -c "import json,sys; print(json.load(sys.stdin).get('access_token', ''))" 2>/dev/null)
if [ -n "$TOKEN" ]; then
    curl -s http://127.0.0.1:8443/api/v1/config -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"auto_response_enabled": true}'
    echo -e "\nDONE! Production settings applied successfully!"
else
    echo -e "\nFailed to enable IPS, API might still be booting up."
fi
