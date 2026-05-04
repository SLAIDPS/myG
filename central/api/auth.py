from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from central.auth import create_access_token, decode_access_token, verify_password
from central.permissions import actions_for_role, pages_for_role


router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginRequest(BaseModel):
    identifier: str
    password: str


@router.post("/login")
async def login(payload: LoginRequest, request: Request):
    user = await request.app.state.store.get_user_by_username(payload.identifier)
    # Also check by email if not found by username
    if not user:
        user = await request.app.state.store.get_user_by_email(payload.identifier)

    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    await request.app.state.store.update_user(
        user["username"],
        {"last_login": datetime.now(UTC)},
    )
    token = create_access_token(user["username"], user["role"])
    await request.app.state.store.append_audit_event(
        {
            "actor_id": user["user_id"],
            "actor_username": user["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "login",
            "target_type": "user",
            "target_id": user["user_id"],
            "before": None,
            "after": {"role": user["role"]},
            "timestamp": datetime.now(UTC),
        }
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name"),
            "pages": pages_for_role(user["role"]),
            "actions": actions_for_role(user["role"]),
        },
    }


@router.post("/logout")
async def logout():
    return {"status": "ok"}


@router.get("/me")
async def get_me(request: Request):
    from fastapi import Depends
    from central.middleware.rbac import get_current_user
    user = await get_current_user(request)
    return {
        "user_id": user["user_id"],
        "username": user["username"],
        "role": user["role"],
        "full_name": user.get("full_name"),
        "pages": pages_for_role(user["role"]),
        "actions": actions_for_role(user["role"]),
    }


@router.get("/providers")
async def get_providers():
    return {"local": True, "oidc": False}


class RefreshRequest(BaseModel):
    token: str


@router.post("/token/refresh")
async def refresh_token(payload: RefreshRequest, request: Request):
    claims = decode_access_token(payload.token)
    user = await request.app.state.store.get_user_by_username(claims.get("sub", ""))
    if not user:
        raise HTTPException(status_code=401, detail="Unknown user")
    token = create_access_token(user["username"], user["role"])
    return {"access_token": token, "token_type": "bearer"}
