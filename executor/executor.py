from __future__ import annotations

import hashlib
import hmac
import json
import os
import shlex
import subprocess
import time
from pathlib import Path

from flask import Flask, jsonify, request


import logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("slaid.executor")

APPROVED_PATH = Path(__file__).with_name("approved_commands.json")
NONCE_PATH = Path(os.getenv("SLAID_NONCE_PATH", "/var/lib/slaid-executor/nonces.json"))
HMAC_SECRET = os.getenv("SLAID_EXECUTOR_HMAC_SECRET", "change-me")
EXECUTOR_SAFE_MODE = os.getenv("SLAID_EXECUTOR_SAFE_MODE", "true").lower() == "true"

if EXECUTOR_SAFE_MODE:
    log.info("Executor started in SAFE MODE – commands will be validated but not run.")
else:
    log.warning("Executor started in ACTIVE MODE – commands will be executed on the host.")

app = Flask(__name__)


def load_approved() -> dict:
    return json.loads(APPROVED_PATH.read_text(encoding="utf-8"))


def load_nonces() -> dict:
    if not NONCE_PATH.exists():
        return {}
    return json.loads(NONCE_PATH.read_text(encoding="utf-8"))


def save_nonces(nonces: dict) -> None:
    NONCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    NONCE_PATH.write_text(json.dumps(nonces), encoding="utf-8")


def verify_signature(body: bytes, signature: str) -> bool:
    expected = hmac.new(HMAC_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


@app.post("/execute")
def execute():
    body = request.get_data()
    signature = request.headers.get("X-Signature", "")
    if not verify_signature(body, signature):
        return jsonify({"error": "invalid signature"}), 401

    payload = request.get_json(force=True)
    nonces = load_nonces()
    nonce = payload.get("nonce")
    if not nonce or nonce in nonces:
        return jsonify({"error": "replayed nonce"}), 409

    approved = load_approved()
    command_type = payload.get("command_type")
    template = approved.get(command_type)
    if not template:
        return jsonify({"error": "command not approved"}), 403

    try:
        command = template.format(**(payload.get("params") or {}))
    except KeyError as exc:
        return jsonify({"error": f"missing parameter {exc.args[0]}"}), 400

    nonces[nonce] = int(time.time())
    save_nonces(nonces)

    if EXECUTOR_SAFE_MODE:
        log.info("SAFE_MODE: command validated but suppressed: %s", command)
        return jsonify({"status": "accepted", "mode": "safe", "command": command})

    log.info("EXECUTING: %s", command)
    result = subprocess.run(shlex.split(command), capture_output=True, text=True, check=False)
    log.info("RESULT: code=%d", result.returncode)
    return jsonify(
        {
            "status": "executed",
            "command": command,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9001)
