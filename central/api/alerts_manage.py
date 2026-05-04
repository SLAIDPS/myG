from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request

from central.middleware.rbac import ensure_permission, get_current_user
from central.models.schemas import AlertActionRequest


router = APIRouter(prefix="/api/v1/alerts", tags=["alerts-manage"])


@router.post("/{alert_id}")
async def update_alert(alert_id: str, payload: AlertActionRequest, request: Request, actor=Depends(get_current_user)):
    permission = {
        "acknowledged": "A3",
        "escalated": "A4",
        "resolved": "A5",
        "false_positive": "A6",
    }.get(payload.status)
    if not permission:
        raise HTTPException(status_code=400, detail="Unsupported alert action")
    await ensure_permission(request, actor, permission)
    updated = await request.app.state.store.update_alert(alert_id, payload.status, payload.notes, actor["username"])
    if not updated:
        raise HTTPException(status_code=404, detail="Alert not found")
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": f"alert.{payload.status}",
            "target_type": "alert",
            "target_id": alert_id,
            "before": None,
            "after": {"status": payload.status, "notes": payload.notes},
            "timestamp": datetime.now(UTC),
        }
    )
    request.app.state.events.publish("alert.updated", {"alert_id": alert_id, "status": payload.status})
    return updated
