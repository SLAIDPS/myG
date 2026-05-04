from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.request
from typing import Any


EXECUTOR_SHARED_SECRET = os.getenv("SLAID_EXECUTOR_HMAC_SECRET", "change-me")


class ActionPusher:
    def __init__(self, secret: str = EXECUTOR_SHARED_SECRET) -> None:
        self.secret = secret.encode("utf-8")

    def build_signed_payload(self, command_type: str, params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        payload = {
            "command_type": command_type,
            "params": params,
            "nonce": f"{int(time.time() * 1000)}-{os.getpid()}",
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(self.secret, body, hashlib.sha256).hexdigest()
        return payload, signature

    def push(self, executor_url: str, command_type: str, params: dict[str, Any]) -> dict[str, Any]:
        payload, signature = self.build_signed_payload(command_type, params)
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            f"{executor_url.rstrip('/')}/execute",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Signature": signature,
            },
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            raw = response.read().decode("utf-8").strip() or "{}"
            return json.loads(raw)
