from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from central.middleware.rbac import require_permission


router = APIRouter(prefix="/api/v1/config", tags=["config"])


class ThresholdConfigRequest(BaseModel):
    floor: float
    low_proba: float
    high_proba: float
    curve_power: float


@router.get("")
async def get_config(request: Request, _user=Depends(require_permission("F1"))):
    return await request.app.state.store.get_config()


@router.post("")
async def update_config(payload: dict[str, Any], request: Request, actor=Depends(require_permission("F4"))):
    before = await request.app.state.store.get_config()
    await request.app.state.store.set_config(payload)
    after = await request.app.state.store.get_config()
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "config.update",
            "target_type": "config",
            "target_id": "runtime",
            "before": before,
            "after": after,
            "timestamp": datetime.now(UTC),
        }
    )
    # Publish update event so other components can refresh
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    return after


@router.post("/thresholds")
async def update_thresholds(payload: ThresholdConfigRequest, request: Request, actor=Depends(require_permission("F4"))):
    before = await request.app.state.store.get_config()
    after = {"ml_thresholds": payload.model_dump(), "updated_at": datetime.now(UTC)}
    await request.app.state.store.set_config(after)
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "config.update",
            "target_type": "config",
            "target_id": "ml_thresholds",
            "before": before,
            "after": after,
            "timestamp": datetime.now(UTC),
        }
    )
    return after
