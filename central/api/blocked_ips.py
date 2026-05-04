from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request

from central.auth import random_id
from central.middleware.rbac import ensure_permission, get_current_user, require_permission
from central.models.schemas import BlockedIPCreateRequest


router = APIRouter(prefix="/api/v1/blocked-ips", tags=["blocked-ips"])


@router.get("")
async def list_blocked_ips(request: Request, status: str = "active", _user=Depends(require_permission("C1"))):
    return await request.app.state.store.list_blocked_ips(status=status)


@router.post("")
async def create_blocked_ip(payload: BlockedIPCreateRequest, request: Request, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "C2")
    if await request.app.state.store.get_blocked_ip(payload.ip):
        raise HTTPException(status_code=409, detail="IP is already tracked")

    now = datetime.now(UTC)
    document = {
        "ip": payload.ip,
        "status": "active",
        "source": payload.source,
        "reason": payload.reason,
        "agent_id": payload.agent_id,
        "blocked_at": now,
        "created_by": actor["username"],
    }
    created = await request.app.state.store.create_blocked_ip(document)
    command = {
        "command_id": random_id("CMD"),
        "agent_id": payload.agent_id or "executor",
        "command_type": "block_ip",
        "params": {"ip": payload.ip, "reason": payload.reason or "manual block"},
        "status": "pending",
        "created_at": now,
        "updated_at": now,
        "created_by": actor["username"],
        "executor_url": payload.executor_url,
        "timeline": [{"status": "pending", "timestamp": now.isoformat(), "message": "Block requested"}],
    }
    await request.app.state.store.create_command(command)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "blocked_ip.create",
            "target_type": "ip",
            "target_id": payload.ip,
            "before": None,
            "after": document,
            "timestamp": now,
        }
    )
    request.app.state.events.publish("blocked_ip.created", {"ip": payload.ip, "source": payload.source})
    request.app.state.events.publish("command.created", {"command_id": command["command_id"], "command_type": "block_ip"})
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    return {"blocked_ip": created, "command": command}


@router.delete("/{ip}")
async def delete_blocked_ip(ip: str, request: Request, reason: str | None = None, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "C3")
    existing = await request.app.state.store.get_blocked_ip(ip)
    if not existing or existing.get("status") != "active":
        raise HTTPException(status_code=404, detail="Blocked IP not found")
    updated = await request.app.state.store.remove_blocked_ip(ip, actor["username"], reason)
    now = datetime.now(UTC)
    command = {
        "command_id": random_id("CMD"),
        "agent_id": existing.get("agent_id") or "executor",
        "command_type": "unblock_ip",
        "params": {"ip": ip, "reason": reason or "manual unblock"},
        "status": "pending",
        "created_at": now,
        "updated_at": now,
        "created_by": actor["username"],
        "timeline": [{"status": "pending", "timestamp": now.isoformat(), "message": "Unblock requested"}],
    }
    await request.app.state.store.create_command(command)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "blocked_ip.release",
            "target_type": "ip",
            "target_id": ip,
            "before": existing,
            "after": updated,
            "timestamp": now,
        }
    )
    request.app.state.events.publish("blocked_ip.released", {"ip": ip})
    request.app.state.events.publish("command.created", {"command_id": command["command_id"], "command_type": "unblock_ip"})
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    return {"blocked_ip": updated, "command": command}


@router.get("/export")
async def export_blocked_ips(request: Request, format: str = "json", _user=Depends(require_permission("C1"))):
    items = await request.app.state.store.list_blocked_ips(status="")
    return {"resource": "blocked-ips", "format": format, "count": len(items), "items": items}
