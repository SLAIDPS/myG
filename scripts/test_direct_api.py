import requests
import json
import time
import os

CENTRAL_URL = os.getenv("SLAID_CENTRAL_URL", "http://127.0.0.1:8443")
AGENT_ID = "test-agent"
HMAC_SECRET = os.getenv("SLAID_HMAC_SECRET")
ADMIN_PASSWORD = os.getenv("SLAID_ADMIN_PASSWORD")


def require_env(name, value):
    if value:
        return value
    raise SystemExit(f"Set {name} before running this script")

def main():
    # 1. Login to get token
    login_resp = requests.post(
        f"{CENTRAL_URL}/api/v1/auth/login",
        json={"username": "admin", "password": require_env("SLAID_ADMIN_PASSWORD", ADMIN_PASSWORD)},
    )
    token = login_resp.json()["access_token"]
    
    # 2. Prepare logs
    logs = []
    for i in range(10):
        logs.append({
            "log_type": "auth",
            "timestamp": f"2026-04-30T12:10:{i:02d}Z",
            "raw_message": f"sshd[123]: Failed password for root from 10.0.0.99 port 22",
            "ip": "10.0.0.99",
            "status": "failed",
            "event": "ssh_auth"
        })
    
    payload = {
        "agent_id": AGENT_ID,
        "logs": logs
    }
    
    # 3. Send logs
    # We need to compute HMAC if we want to be realistic, or just bypass if possible.
    # But Central API requires it.
    import hmac
    import hashlib
    from datetime import datetime, timezone
    
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = hmac.new(require_env("SLAID_HMAC_SECRET", HMAC_SECRET).encode("utf-8"), body, hashlib.sha256).hexdigest()
    
    headers = {
        "Content-Type": "application/json",
        "X-Agent-ID": AGENT_ID,
        "X-Timestamp": datetime.now(timezone.utc).isoformat(),
        "X-HMAC-SHA256": signature,
        "X-Client-CN": AGENT_ID,
        "X-Batch-ID": "test-batch-001"
    }
    
    resp = requests.post(f"{CENTRAL_URL}/api/v1/logs", data=body, headers=headers)
    print(f"Log ingestion: {resp.status_code} {resp.text}")
    
    # 4. Poll for alert
    print("Waiting for alert...")
    for _ in range(10):
        alerts = requests.get(f"{CENTRAL_URL}/api/v1/alerts", headers={"Authorization": f"Bearer {token}"}).json()
        if any("ssh_brute_force" in str(a) for a in alerts):
            print("SUCCESS: Alert detected!")
            print(json.dumps(alerts[0], indent=2))
            return
        time.sleep(1)
    print("FAILURE: Alert not detected.")

if __name__ == "__main__":
    main()
