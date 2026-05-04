from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from typing import Any

PBKDF2_ITERATIONS = 260_000
PBKDF2_SALT_BYTES = 16


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(PBKDF2_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str | None, expected_hash: str | None) -> bool:
    if not salt_hex or not expected_hash:
        return False
    _, digest_hex = hash_password(password, salt_hex)
    return hmac.compare_digest(digest_hex, expected_hash)


def generate_secret_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def serialise_audit_details(details: dict[str, Any] | None) -> str:
    if not details:
        return "{}"
    return json.dumps(details, sort_keys=True, separators=(",", ":"))


def build_audit_hash(previous_hash: str | None, payload: dict[str, Any]) -> str:
    serialised = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256()
    digest.update((previous_hash or "").encode("utf-8"))
    digest.update(serialised.encode("utf-8"))
    return digest.hexdigest()
