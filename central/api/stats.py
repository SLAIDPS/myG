from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from central.middleware.rbac import require_role


router = APIRouter(prefix="/api/v1/stats", tags=["stats"])


@router.get("")
async def get_stats(request: Request, _user=Depends(require_role("admin", "security_user"))):
    return await request.app.state.store.get_stats()

@router.get("/traffic")
async def get_traffic(request: Request, window_minutes: int = 15, _user=Depends(require_role("admin", "security_user"))):
    return await request.app.state.store.get_traffic_stats(window_minutes)
