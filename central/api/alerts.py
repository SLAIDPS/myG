from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Request

from central.middleware.rbac import require_permission


router = APIRouter(prefix="/api/v1", tags=["alerts"])


@router.get("/alerts")
async def list_alerts(
    request: Request,
    status: str | None = None,
    severity: str | None = None,
    assigned_to: str | None = None,
    agent_id: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    q: str | None = None,
    limit: int = 200,
    _user=Depends(require_permission("A1")),
):
    return await request.app.state.store.list_alerts(
        status=status,
        severity=severity,
        assigned_to=assigned_to,
        agent_id=agent_id,
        from_time=from_time,
        to_time=to_time,
        query=q,
        limit=limit,
    )
