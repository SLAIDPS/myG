from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from central.auth import hash_password, random_id
from central.middleware.rbac import require_permission


router = APIRouter(prefix="/api/v1/users", tags=["users"])


class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: str
    full_name: str
    email: str


class UserUpdateRequest(BaseModel):
    role: str | None = None
    full_name: str | None = None
    email: str | None = None
    is_active: bool | None = None


@router.get("")
async def list_users(request: Request, _user=Depends(require_permission("U1"))):
    users = await request.app.state.store.list_users()
    return [
        {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name"),
            "email": user.get("email"),
            "is_active": user.get("is_active", True),
            "last_login": user.get("last_login"),
        }
        for user in users
    ]


@router.post("")
async def create_user(payload: UserCreateRequest, request: Request, actor=Depends(require_permission("U2"))):
    existing = await request.app.state.store.get_user_by_username(payload.username)
    if existing:
        raise HTTPException(status_code=409, detail="User already exists")
    document = {
        "user_id": random_id("USR"),
        "username": payload.username,
        "password_hash": hash_password(payload.password),
        "role": payload.role,
        "full_name": payload.full_name,
        "email": str(payload.email),
        "is_active": True,
        "created_at": datetime.now(UTC),
        "updated_at": datetime.now(UTC),
        "last_login": None,
    }
    await request.app.state.store.create_user(document)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "user.create",
            "target_type": "user",
            "target_id": document["user_id"],
            "before": None,
            "after": {"username": document["username"], "role": document["role"]},
            "timestamp": datetime.now(UTC),
        }
    )
    return {
        "user_id": document["user_id"],
        "username": document["username"],
        "role": document["role"],
        "full_name": document["full_name"],
        "email": document["email"],
        "is_active": document["is_active"],
    }


@router.put("/{username}")
async def update_user(username: str, payload: UserUpdateRequest, request: Request, actor=Depends(require_permission("U3"))):
    updates = {key: value for key, value in payload.model_dump().items() if value is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="No updates provided")
    updates["updated_at"] = datetime.now(UTC)
    await request.app.state.store.update_user(username, updates)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "user.update",
            "target_type": "user",
            "target_id": username,
            "before": None,
            "after": updates,
            "timestamp": datetime.now(UTC),
        }
    )
    return {"username": username, "updated": True}


@router.delete("/{username}")
async def deactivate_user(username: str, request: Request, actor=Depends(require_permission("U4"))):
    user = await request.app.state.store.deactivate_user(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "user.delete",
            "target_type": "user",
            "target_id": username,
            "before": None,
            "after": {"is_active": False},
            "timestamp": datetime.now(UTC),
        }
    )
    return {"username": username, "is_active": False}
