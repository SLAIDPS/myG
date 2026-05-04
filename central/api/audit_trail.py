from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from central.middleware.rbac import require_permission


router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("")
async def list_audit_events(request: Request, _user=Depends(require_permission("T1"))):
    return await request.app.state.store.list_audit_events()
