from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

from fastapi import Request

from central.config import HMAC_SHARED_SECRET


class RequestVerifier:
    def __init__(self, hmac_secret: str = HMAC_SHARED_SECRET) -> None:
        self.hmac_secret = hmac_secret.encode("utf-8")

    def verify_hmac(self, body: bytes, provided_signature: str) -> bool:
        expected = hmac.new(self.hmac_secret, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, provided_signature.strip().lower())

    def extract_agent_identity(self, request: Request) -> str | None:
        for key in ("x-client-cn", "x-ssl-client-s-dn-cn", "x-agent-cert-cn"):
            value = request.headers.get(key)
            if value:
                return value.strip()
        return None
