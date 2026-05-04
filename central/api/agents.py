from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status

from central.auth import random_id
from central.middleware.rbac import ensure_permission, get_current_user, require_permission
from central.models.schemas import AgentActionRequest, AgentRegisterRequest, HeartbeatIn


router = APIRouter(prefix="/api/v1", tags=["agents"])


@router.post("/heartbeat", status_code=status.HTTP_202_ACCEPTED)
async def heartbeat(payload: HeartbeatIn, request: Request):
    app_state = request.app.state
    app_state.rate_limiter.check(request, "heartbeat")
    verified_agent_id = app_state.verifier.extract_agent_identity(request)
    if verified_agent_id != payload.agent_id:
        raise HTTPException(status_code=403, detail="Agent identity mismatch")

    previous = await app_state.store.get_agent(payload.agent_id) or {}
    await app_state.store.upsert_agent(
        payload.agent_id,
        {
            "agent_id": payload.agent_id,
            "status": "online",
            "host": request.client.host if request.client else "127.0.0.1",
            "last_heartbeat": datetime.now(UTC),
            "heartbeat_timestamp": payload.timestamp,
            "prev_heartbeat_timestamp": previous.get("heartbeat_timestamp"),
            "log_offsets": payload.log_offsets,
            "prev_offsets": previous.get("log_offsets", {}),
            "uptime_seconds": payload.uptime_seconds,
        },
    )
    return {"status": "accepted"}


@router.get("/agents")
async def list_agents(request: Request, _user=Depends(require_permission("P1"))):
    return await request.app.state.store.list_agents()


@router.post("/agents/register")
async def register_agent(payload: AgentRegisterRequest, request: Request, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "U2")
    now = datetime.now(UTC)
    document = {
        "agent_id": payload.agent_id,
        "campus": payload.campus,
        "hostname": payload.hostname,
        "role": payload.role,
        "status": "registered",
        "registered_at": now,
        "agent_secret": random_id("agtsec"),
        "created_by": actor["username"],
    }
    created = await request.app.state.store.register_agent(document)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "agent.register",
            "target_type": "agent",
            "target_id": payload.agent_id,
            "before": None,
            "after": created,
            "timestamp": now,
        }
    )
    request.app.state.events.publish("agent.registered", {"agent_id": payload.agent_id})
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    return created


@router.post("/agents/{agent_id}/revoke")
async def revoke_agent(agent_id: str, payload: AgentActionRequest, request: Request, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "U3")
    updated = await request.app.state.store.revoke_agent(agent_id, payload.reason)
    if not updated:
        raise HTTPException(status_code=404, detail="Agent not found")
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "agent.revoke",
            "target_type": "agent",
            "target_id": agent_id,
            "before": None,
            "after": updated,
            "timestamp": datetime.now(UTC),
        }
    )
    request.app.state.events.publish("agent.revoked", {"agent_id": agent_id})
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    return updated


@router.post("/agents/{agent_id}/rotate-secret")
async def rotate_agent_secret(agent_id: str, request: Request, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "U3")
    updated = await request.app.state.store.rotate_agent_secret(agent_id)
    if not updated:
        raise HTTPException(status_code=404, detail="Agent not found")
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "agent.rotate_secret",
            "target_type": "agent",
            "target_id": agent_id,
            "before": None,
            "after": {"secret_rotated_at": updated.get("secret_rotated_at")},
            "timestamp": datetime.now(UTC),
        }
    )
    request.app.state.events.publish("agent.secret_rotated", {"agent_id": agent_id})
    return updated


@router.get("/agents/export")
async def export_agents(request: Request, _user=Depends(require_permission("P1"))):
    agents = await request.app.state.store.list_agents()
    return {"count": len(agents), "items": agents}
