from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from central.action_pusher import ActionPusher
from central.auth import random_id
from central.middleware.rbac import ensure_permission, get_current_user, require_permission


router = APIRouter(prefix="/api/v1/commands", tags=["commands"])
APPROVED_COMMANDS = {"block_ip", "unblock_ip", "rate_limit_ip", "kill_process", "isolate_host"}


class CommandRequest(BaseModel):
    agent_id: str
    command_type: str
    params: dict[str, str]
    executor_url: str | None = None


@router.get("")
async def list_commands(
    request: Request,
    agent_id: str | None = None,
    status: str | None = None,
    command_type: str | None = None,
    limit: int = 200,
    _user=Depends(require_permission("C1")),
):
    return await request.app.state.store.list_commands(
        agent_id=agent_id,
        status=status,
        command_type=command_type,
        limit=limit,
    )


@router.post("")
async def push_command(payload: CommandRequest, request: Request, actor=Depends(get_current_user)):
    if payload.command_type not in APPROVED_COMMANDS:
        raise HTTPException(status_code=403, detail="command not approved")
    permission = {
        "block_ip": "C2",
        "unblock_ip": "C3",
        "rate_limit_ip": "C4",
        "kill_process": "C5",
        "isolate_host": "C6",
    }[payload.command_type]
    await ensure_permission(request, actor, permission)
    document = {
        "command_id": random_id("CMD"),
        "agent_id": payload.agent_id,
        "command_type": payload.command_type,
        "params": payload.params,
        "status": "pending",
        "created_at": datetime.now(UTC),
        "updated_at": datetime.now(UTC),
        "created_by": actor["username"],
        "timeline": [{"status": "pending", "timestamp": datetime.now(UTC).isoformat(), "message": "Command queued"}],
    }
    if payload.executor_url:
        result = ActionPusher().push(payload.executor_url, payload.command_type, payload.params)
        document["push_result"] = result
        document["status"] = result.get("status", "pending")
        document["updated_at"] = datetime.now(UTC)
        document["timeline"].append({"status": document["status"], "timestamp": document["updated_at"].isoformat(), "message": "Executor push attempted"})
    await request.app.state.store.create_command(document)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "command.push",
            "target_type": "agent",
            "target_id": payload.agent_id,
            "before": None,
            "after": document,
            "timestamp": datetime.now(UTC),
        }
    )
    request.app.state.events.publish("command.created", document)
    return document
