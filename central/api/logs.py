from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status

from central.middleware.rbac import ensure_permission, get_current_user, require_permission
from central.models.schemas import LogBatchIn
import logging


router = APIRouter(prefix="/api/v1", tags=["logs"])

log = logging.getLogger("slaid.central.api.logs")


def _select_target_queue(queues, log_type: str):
    return queues.rule_queue


@router.post("/logs", status_code=status.HTTP_202_ACCEPTED)
async def ingest_logs(
    batch: LogBatchIn,
    request: Request,
    response: Response,
    x_batch_id: str = Header(..., alias="X-Batch-ID"),
    x_agent_id: str = Header(..., alias="X-Agent-ID"),
    x_timestamp: str = Header(..., alias="X-Timestamp"),
    x_hmac_sha256: str = Header(..., alias="X-HMAC-SHA256"),
):
    app_state = request.app.state
    app_state.rate_limiter.check(request, "logs")
    if app_state.queues.saturated():
        raise HTTPException(status_code=429, detail="Queue backpressure triggered")

    raw_body = await request.body()
    verified_agent_id = app_state.verifier.extract_agent_identity(request)
    if not verified_agent_id:
        raise HTTPException(status_code=401, detail="Missing client certificate identity")

    if not app_state.verifier.verify_hmac(raw_body, x_hmac_sha256):
        raise HTTPException(status_code=401, detail="Invalid HMAC signature")

    if x_agent_id != batch.agent_id or verified_agent_id != batch.agent_id:
        await app_state.store.append_audit_event(
            {
                "actor_id": "system",
                "actor_username": "system",
                "actor_ip": request.client.host if request.client else "unknown",
                "action": "security.identity_mismatch",
                "target_type": "agent",
                "target_id": batch.agent_id,
                "before": {"header_agent_id": x_agent_id, "cert_agent_id": verified_agent_id},
                "after": {"payload_agent_id": batch.agent_id},
                "timestamp": datetime.now(UTC),
            }
        )
        raise HTTPException(status_code=403, detail="Agent identity mismatch")

    accepted = await app_state.store.check_and_store_batch(x_batch_id, verified_agent_id)
    if not accepted:
        raise HTTPException(status_code=409, detail="Duplicate batch_id")

    received_at = datetime.now(UTC)
    for log in batch.logs:
        document = {
            "verified_agent_id": verified_agent_id,
            "verified_campus": batch.campus,
            "received_at": received_at,
            "batch_id": x_batch_id,
            "timestamp": log.timestamp,
            "log_type": log.log_type,
            "log_data": log.model_dump(),
        }
        try:
            target_queue = _select_target_queue(app_state.queues, log.log_type)
            await target_queue.put(document)
        except Exception:
            log.exception("Failed to enqueue log for type %s", log.log_type)
            # best-effort: continue to next log rather than failing the whole batch
            continue

    response.headers["X-Received-At"] = received_at.isoformat()
    response.headers["X-Queue-Mode"] = "async"
    return {"status": "accepted", "queued": len(batch.logs), "timestamp": x_timestamp}


@router.get("/logs")
async def list_logs(
    request: Request,
    agent_id: str | None = None,
    log_type: str | None = None,
    detection_result: str | None = None,
    severity: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    q: str | None = None,
    limit: int = 100,
    actor=Depends(get_current_user),
):
    await ensure_permission(request, actor, "L2" if q else "L1")
    return await request.app.state.store.list_logs(
        agent_id=agent_id,
        log_type=log_type,
        detection_result=detection_result,
        severity=severity,
        from_time=from_time,
        to_time=to_time,
        query=q,
        limit=limit,
    )


@router.get("/raw-logs")
async def list_raw_logs(
    request: Request,
    agent_id: str | None = None,
    log_type: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    q: str | None = None,
    limit: int = 100,
    actor=Depends(get_current_user),
):
    await ensure_permission(request, actor, "L2" if q else "L1")
    return await request.app.state.store.list_raw_logs(
        agent_id=agent_id,
        log_type=log_type,
        from_time=from_time,
        to_time=to_time,
        query=q,
        limit=limit,
    )


@router.get("/raw-logs/export")
async def export_raw_logs(
    request: Request,
    format: str = "json",
    actor=Depends(get_current_user),
):
    await ensure_permission(request, actor, "L1")
    items = await request.app.state.store.list_raw_logs(limit=1000)
    return {"resource": "raw-logs", "format": format, "count": len(items), "items": items}


@router.delete("/logs")
async def clear_logs(request: Request, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "L4")
    cleared = await request.app.state.store.clear_logs()
    await request.app.state.store.append_audit_event(
        {
            "actor_id": actor["user_id"],
            "actor_username": actor["username"],
            "actor_ip": request.client.host if request.client else "unknown",
            "action": "logs.clear",
            "target_type": "logs",
            "target_id": "all",
            "before": cleared,
            "after": {"cleared": True},
            "timestamp": datetime.now(UTC),
        }
    )
    request.app.state.events.publish("logs.cleared", cleared)
    request.app.state.events.publish("stats.updated", await request.app.state.store.get_stats())
    return cleared
