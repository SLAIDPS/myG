from __future__ import annotations

from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Request

from central.auth import decode_access_token
from central.permissions import has_permission


async def _audit_access(request: Request, user: dict | None, permission: str, outcome: str, reason: str | None = None) -> None:
    store = getattr(request.app.state, "store", None)
    if store is None:
        return
    await store.append_audit_event(
        {
            "actor_id": user.get("user_id") if user else "anonymous",
            "actor_username": user.get("username") if user else "anonymous",
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "access.attempt",
            "target_type": "permission",
            "target_id": permission,
            "before": {"role": user.get("role") if user else "anonymous"},
            "after": {"outcome": outcome, "reason": reason},
            "timestamp": datetime.now(UTC),
        }
    )


async def get_current_user(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
):
    if not authorization or not authorization.startswith("Bearer "):
        await _audit_access(request, None, "auth", "denied", "missing_bearer_token")
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        payload = decode_access_token(token)
    except Exception as exc:
        await _audit_access(request, None, "auth", "denied", "invalid_token")
        raise HTTPException(status_code=401, detail="Invalid token") from exc

    user = await request.app.state.store.get_user_by_username(payload.get("sub", ""))
    if not user or not user.get("is_active", True):
        await _audit_access(request, user, "auth", "denied", "inactive_or_missing_user")
        raise HTTPException(status_code=401, detail="User is not active")
    return user


def require_role(*allowed_roles: str):
    async def dependency(request: Request, user=Depends(get_current_user)):
        if user.get("role") not in allowed_roles:
            await _audit_access(request, user, f"role:{','.join(allowed_roles)}", "denied", "insufficient_role")
            raise HTTPException(status_code=403, detail="Insufficient role")
        await _audit_access(request, user, f"role:{','.join(allowed_roles)}", "allowed")
        return user

    return dependency


def require_permission(permission: str):
    async def dependency(request: Request, user=Depends(get_current_user)):
        await ensure_permission(request, user, permission)
        return user

    return dependency


async def ensure_permission(request: Request, user: dict, permission: str) -> None:
    if not has_permission(user.get("role", ""), permission):
        await _audit_access(request, user, permission, "denied", "permission_not_granted")
        raise HTTPException(status_code=403, detail="Permission denied")
    await _audit_access(request, user, permission, "allowed")
