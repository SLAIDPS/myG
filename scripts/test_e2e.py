import time
import os
import subprocess
import requests
import json
from pathlib import Path

CENTRAL_URL = "http://127.0.0.1:8443"
LOG_FILE = "/tmp/test_auth.log"
ADMIN_PASSWORD = os.getenv("SLAID_ADMIN_PASSWORD")


def require_env(name, value):
    if value:
        return value
    raise SystemExit(f"Set {name} before running this script")

def setup_log():
    with open(LOG_FILE, "w") as f:
        f.write("Apr 30 12:00:00 hq-server sshd[123]: Accepted password for root from 192.168.1.1 port 22 ssh2\n")

def trigger_attack():
    with open(LOG_FILE, "a") as f:
        # Trigger ssh_brute_force rule (5+ failed logins)
        for i in range(10):
            f.write(f"Apr 30 12:05:{i:02d} hq-server sshd[123]: Failed password for invalid user admin from 10.0.0.99 port 22 ssh2\n")
            f.flush()
    print("Injected 10 failed login attempts.")

def main():
    setup_log()
    
    # Start agent in background
    env = os.environ.copy()
    env["SLAID_STARTUP_CATCHUP_MODE"] = "from_start"
    env["SLAID_AUTH_LOG"] = LOG_FILE
    env["SLAID_CENTRAL_URL"] = CENTRAL_URL
    env["SLAID_USE_DEMO_LOGS"] = "false"
    env["SLAID_STATE_PATH"] = "/tmp/agent_state.json"
    
    print("Starting agent...")
    agent_proc = subprocess.Popen(["./.venv/bin/python", "agent/agent.py"], env=env, cwd=".")
    
    try:
        time.sleep(10) # wait for agent to start and heartbeat
        trigger_attack()
        
        print("Waiting for detection...")
        for _ in range(30):
            try:
                # Use admin credentials to check alerts
                # But first we need to login
                auth_resp = requests.post(
                    f"{CENTRAL_URL}/api/v1/auth/login",
                    json={"username": "admin", "password": require_env("SLAID_ADMIN_PASSWORD", ADMIN_PASSWORD)},
                    verify=False,
                    timeout=5,
                )
                token = auth_resp.json().get("access_token")
                
                resp = requests.get(f"{CENTRAL_URL}/api/v1/alerts", 
                                  headers={"Authorization": f"Bearer {token}"},
                                  verify=False, timeout=5)
                alerts = resp.json()
                if any("ssh_brute_force" in str(a.get("rule_matches", "")) for a in alerts):
                    print("SUCCESS: Alert detected!")
                    print(json.dumps(alerts[0], indent=2))
                    return
            except Exception as e:
                print(f"Polling... {e}")
            time.sleep(2)
        
        print("FAILURE: Alert not detected within timeout.")
        
    finally:
        agent_proc.terminate()
        agent_proc.wait()

if __name__ == "__main__":
    main()
