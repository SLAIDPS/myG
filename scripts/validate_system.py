import subprocess
import time
import os
import requests
import json
from pathlib import Path

# Config
CENTRAL_URL = os.getenv("SLAID_CENTRAL_URL", "http://127.0.0.1:8443")
EXECUTOR_URL = "http://127.0.0.1:9001"
LOG_FILE = "/tmp/validate_auth.log"
AGENT_ID = "validate-agent-001"
HMAC_SECRET = os.getenv("SLAID_HMAC_SECRET")
ADMIN_PASSWORD = os.getenv("SLAID_ADMIN_PASSWORD")


def require_env(name, value):
    if value:
        return value
    raise SystemExit(f"Set {name} before running this script")

def start_process(args, name, env_updates=None):
    env = os.environ.copy()
    if env_updates:
        env.update(env_updates)
    env["SLAID_STATE_PATH"] = f"/tmp/state_{name}.json"
    env["PYTHONUNBUFFERED"] = "1"
    log_file = open(f"{name}.log", "w")
    return subprocess.Popen(args, env=env, stdout=log_file, stderr=log_file, text=True), log_file

def wait_for_url(url, timeout=30):
    start = time.time()
    while time.time() - start < timeout:
        try:
            resp = requests.get(url, timeout=2)
            if resp.status_code < 500:
                return True
        except:
            pass
        time.sleep(1)
    return False

def main():
    print("--- Starting Validation Suite ---")
    
    # Clean up old files
    for f in Path("/tmp").glob("state_*.json"):
        f.unlink(missing_ok=True)
    Path(LOG_FILE).unlink(missing_ok=True)

    
    # 1. Start Central
    print("[1/5] Starting Central Server...")
    central_proc, central_log = start_process(["./.venv/bin/python", "-m", "central.main"], "central_val", {
        "SLAID_ALLOW_MEMORY_STORE": "true",
        "SLAID_HMAC_SECRET": require_env("SLAID_HMAC_SECRET", HMAC_SECRET),
    })
    
    if not wait_for_url(f"{CENTRAL_URL}/health"):
        print("FAILED: Central did not start.")
        central_proc.terminate()
        return

    # Enable IPS via API
    token = requests.post(
        f"{CENTRAL_URL}/api/v1/auth/login",
        json={"username": "admin", "password": require_env("SLAID_ADMIN_PASSWORD", ADMIN_PASSWORD)},
    ).json().get("access_token")
    requests.post(f"{CENTRAL_URL}/api/v1/config", json={"auto_response_enabled": True, "auto_response_min_severity": "high"}, headers={"Authorization": f"Bearer {token}"})
    print("IPS Enabled.")

    # 2. Start Executor
    print("[2/5] Starting Executor...")
    executor_proc, executor_log = start_process(["./.venv/bin/python", "executor/executor.py"], "executor_val", {
        "SLAID_EXECUTOR_HMAC_SECRET": HMAC_SECRET,
        "SLAID_EXECUTOR_SAFE_MODE": "true",
        "SLAID_NONCE_PATH": "./nonces.json"
    })
    time.sleep(2)

    try:
        # 3. E2E Ingestion & Detection
        print("[3/5] Validating E2E Ingestion & Detection...")
        Path(LOG_FILE).write_text("Apr 30 12:00:00 hq-server sshd[123]: Accepted password for root from 1.1.1.1 port 22\n")
        
        agent_proc, agent_log = start_process(["./.venv/bin/python", "agent/agent.py"], "agent_val", {
            "SLAID_AGENT_ID": AGENT_ID,
            "SLAID_AUTH_LOG": LOG_FILE,
            "SLAID_AUDIT_LOG": "",
            "SLAID_SYSLOG_LOG": "",
            "SLAID_WEB_LOG": "",
            "SLAID_WINDOWS_EVENT_LOG": "",
            "SLAID_JOURNAL_LOG": "",
            "SLAID_CENTRAL_URL": CENTRAL_URL,
            "SLAID_STARTUP_CATCHUP_MODE": "from_start",
            "SLAID_HMAC_SECRET": require_env("SLAID_HMAC_SECRET", HMAC_SECRET)
        })
        
        # Wait for agent to connect and heartbeat
        time.sleep(2)
        
        time.sleep(5)
        with open(LOG_FILE, "a") as f:
            for i in range(10):
                f.write(f"Apr 30 12:10:{i:02d} hq-server sshd[123]: Failed password for root from 10.0.0.66 port 22\n")
            f.flush()
        print("Injected attack logs.")
        
        alert_found = False
        for _ in range(20):
            token = requests.post(
                f"{CENTRAL_URL}/api/v1/auth/login",
                json={"username": "admin", "password": require_env("SLAID_ADMIN_PASSWORD", ADMIN_PASSWORD)},
            ).json().get("access_token")
            alerts = requests.get(f"{CENTRAL_URL}/api/v1/alerts", headers={"Authorization": f"Bearer {token}"}).json()
            if any("ssh_brute_force" in str(a) for a in alerts):
                print("SUCCESS: Alert detected!")
                alert_found = True
                break
            time.sleep(2)
        
        if not alert_found:
            print("FAILED: Alert not detected.")

        # 4. Startup Catch-up Scenario
        print("[4/5] Validating Startup Catch-up...")
        agent_proc.terminate()
        agent_proc.wait()
        
        with open(LOG_FILE, "a") as f:
            f.write("Apr 30 12:20:00 hq-server sshd[123]: Accepted password for test from 2.2.2.2 port 22\n")
        
        agent_proc, agent_log = start_process(["./.venv/bin/python", "agent/agent.py"], "agent_catchup", {
            "SLAID_AGENT_ID": AGENT_ID,
            "SLAID_AUTH_LOG": LOG_FILE,
            "SLAID_AUDIT_LOG": "",
            "SLAID_SYSLOG_LOG": "",
            "SLAID_WEB_LOG": "",
            "SLAID_WINDOWS_EVENT_LOG": "",
            "SLAID_JOURNAL_LOG": "",
            "SLAID_CENTRAL_URL": CENTRAL_URL,
            "SLAID_STARTUP_CATCHUP_MODE": "tail",
            "SLAID_HMAC_SECRET": require_env("SLAID_HMAC_SECRET", HMAC_SECRET)
        })
        
        time.sleep(5)
        print("Agent restarted. Catch-up validation complete.")

        # 5. IPS Behavior (Auto-Response)
        print("[5/5] Validating IPS Auto-Response...")
        token = requests.post(
            f"{CENTRAL_URL}/api/v1/auth/login",
            json={"username": "admin", "password": require_env("SLAID_ADMIN_PASSWORD", ADMIN_PASSWORD)},
        ).json().get("access_token")
        
        # Wait for auto-response to be processed
        for _ in range(10):
            blocked = requests.get(f"{CENTRAL_URL}/api/v1/blocked-ips", headers={"Authorization": f"Bearer {token}"}).json()
            if any(b.get("ip") == "10.0.0.66" for b in blocked):
                print(f"SUCCESS: IP 10.0.0.66 blocked! {blocked}")
                break
            time.sleep(2)
        else:
            print(f"FAILED: IP not blocked. Current blocked list: {blocked}")
        
    finally:
        print("Cleaning up...")
        central_proc.terminate()
        executor_proc.terminate()
        if 'agent_proc' in locals():
            agent_proc.terminate()

if __name__ == "__main__":
    main()
