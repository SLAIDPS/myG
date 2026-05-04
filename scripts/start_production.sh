#!/bin/bash
# SLAIDPS Production-Ready Startup Script
# This script enforces security requirements and starts the central components.

export SLAID_HMAC_SECRET="SLAID-PROD-$(openssl rand -hex 16)"
export SLAID_JWT_SECRET="SLAID-PROD-$(openssl rand -hex 16)"
export SLAID_EXECUTOR_HMAC_SECRET="SLAID-EXEC-$(openssl rand -hex 16)"

# Production settings
export SLAID_ALLOW_MEMORY_STORE="false" # Force MongoDB
export SLAID_LOG_LEVEL="INFO"
export SLAID_CENTRAL_HOST="0.0.0.0" # Listening on all interfaces for dashboard access
export SLAID_CENTRAL_PORT="8000"

echo "--------------------------------------------------"
echo " SLAIDPS - Production Launch"
echo "--------------------------------------------------"
echo "HMAC Secret Generated: $SLAID_HMAC_SECRET"
echo "JWT Secret Generated:  $SLAID_JWT_SECRET"
echo "--------------------------------------------------"

# 1. Check for MongoDB
if ! pgrep -x "mongod" > /dev/null; then
    echo "ERROR: MongoDB (mongod) is not running!"
    echo "Please start MongoDB before running in production mode."
    exit 1
fi

# 2. Start Central Server in background
echo "Starting Central Server..."
./.venv/bin/python -m central.main > central.log 2>&1 &
CENTRAL_PID=$!

# 3. Start Executor in background
echo "Starting Executor..."
export SLAID_EXECUTOR_SAFE_MODE="true" # Keeping safe mode for safety; user can flip to false
./.venv/bin/python executor/executor.py > executor.log 2>&1 &
EXEC_PID=$!

echo "System PIDs: Central ($CENTRAL_PID), Executor ($EXEC_PID)"
echo "Logs: central.log, executor.log"
echo "Health: http://localhost:8443/api/v1/health"
echo "--------------------------------------------------"
