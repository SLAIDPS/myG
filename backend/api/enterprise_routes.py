from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from api.enterprise_schemas import (
    CollectorBatchRequest,
    CollectorBatchResponse,
    CollectorOut,
    EnterpriseAgentEnrollRequest,
    EnterpriseAgentEnrollResponse,
    EnterpriseAgentHeartbeatRequest,
    EnterpriseAgentHeartbeatResponse,
    EnterpriseAlertOut,
    EnterpriseAlertResponse,
    EnterpriseEventOut,
    EnterpriseSearchResponse,
    RawArchiveOut,
    RawArchiveResponse,
)
from database.db import get_db
from database.models import Collector, LogEntry, RawArchive, User
from services.enterprise_pipeline import enterprise_pipeline
from api.routes import (
    ADMIN_ONLY_ROLES,
    READ_ROLES,
    _append_audit_event,
    _require_role,
    get_current_user,
)

router = APIRouter(prefix="/v1", tags=["Enterprise"])
log = logging.getLogger("slaid.api.enterprise")


def _event_out(entry: LogEntry) -> EnterpriseEventOut:
    return EnterpriseEventOut(
        id=entry.id,
        agent_id=entry.agent_name or "",
        host=entry.host,
        host_id=entry.host_id,
        campus_id=entry.campus_id,
        site_id=entry.site_id,
        collector_id=entry.collector_id,
        os_type=entry.os_type,
        log_type=entry.log_type,
        source=entry.source,
        source_timestamp=entry.source_timestamp,
        ip=entry.ip,
        event=entry.event,
        status=entry.status,
        score=entry.score,
        reason=entry.reason,
        sequence=entry.sequence,
        checkpoint=entry.checkpoint,
        archive_id=entry.archive_id,
        created_at=entry.created_at,
    )


def _alert_out(entry: LogEntry) -> EnterpriseAlertOut:
    base = _event_out(entry)
    return EnterpriseAlertOut(**base.model_dump(), review_status=entry.review_status)


def _archive_out(archive: RawArchive) -> RawArchiveOut:
    return RawArchiveOut(
        archive_id=archive.archive_id,
        collector_id=archive.collector_id,
        agent_id=archive.agent_name,
        host_id=archive.host_id,
        campus_id=archive.campus_id,
        site_id=archive.site_id,
        first_event_time=archive.first_event_at,
        last_event_time=archive.last_event_at,
        record_count=archive.record_count,
        compression=archive.compression,
        checksum=archive.checksum,
        replay=archive.replay,
        payload_bytes=len(archive.payload or b""),
        created_at=archive.created_at,
    )


def _collector_out(collector: Collector) -> CollectorOut:
    return CollectorOut(
        collector_id=collector.collector_id,
        campus_id=collector.campus_id,
        site_id=collector.site_id,
        status=collector.status,
        detect_only=bool(collector.detect_only),
        spool_depth=collector.spool_depth or 0,
        last_seen=collector.last_seen,
        last_batch_at=collector.last_batch_at,
        source_health=collector.source_health,
        capabilities=collector.capabilities,
    )


@router.post("/agents/enroll", response_model=EnterpriseAgentEnrollResponse)
def enroll_agent_v1(req: EnterpriseAgentEnrollRequest, db: Session = Depends(get_db)):
    try:
        agent, secret = enterprise_pipeline.enroll_agent(db, req)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    db.commit()
    _append_audit_event(
        db,
        actor=req.agent_id,
        actor_role="enterprise_agent",
        action="enterprise_agent_enroll",
        target=req.host_id,
        label="normal",
        details={
            "campus_id": req.campus_id,
            "site_id": req.site_id,
            "collector_id": req.collector_id,
            "os_type": req.os_type,
        },
    )
    db.commit()
    log.info(
        "👤 Enrolled enterprise agent %s on collector=%s campus=%s site=%s",
        req.agent_id,
        req.collector_id,
        req.campus_id,
        req.site_id or "-",
    )
    return EnterpriseAgentEnrollResponse(
        success=True,
        agent_id=agent.name,
        agent_secret=secret,
        detect_only=bool(agent.detect_only),
        enrollment_state=agent.enrollment_state or "enrolled",
        collector_id=agent.collector_id or req.collector_id,
    )


@router.post("/agents/{agent_id}/heartbeat", response_model=EnterpriseAgentHeartbeatResponse)
def heartbeat_agent_v1(agent_id: str, req: EnterpriseAgentHeartbeatRequest, db: Session = Depends(get_db)):
    try:
        agent = enterprise_pipeline.heartbeat_agent(db, agent_id, req)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    db.commit()
    return EnterpriseAgentHeartbeatResponse(
        success=True,
        agent_id=agent.name,
        status=agent.status,
        detect_only=bool(agent.detect_only),
    )


@router.post("/collectors/{collector_id}/batches", response_model=CollectorBatchResponse)
def submit_collector_batch(collector_id: str, req: CollectorBatchRequest, db: Session = Depends(get_db)):
    if any(event.collector_id != collector_id for event in req.events):
        raise HTTPException(status_code=400, detail="Every event collector_id must match the path collector_id")
    try:
        accepted, alerts_created, archive, spool_path = enterprise_pipeline.ingest_collector_batch(db, collector_id, req)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    db.commit()
    return CollectorBatchResponse(
        success=True,
        collector_id=collector_id,
        accepted=accepted,
        alerts_created=alerts_created,
        archive_id=archive.archive_id,
        spool_path=spool_path,
    )


@router.get("/alerts", response_model=EnterpriseAlertResponse)
def get_enterprise_alerts(
    campus_id: str | None = None,
    site_id: str | None = None,
    collector_id: str | None = None,
    host_id: str | None = None,
    os_type: str | None = None,
    log_type: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _require_role(current_user, READ_ROLES, db=db, action="enterprise_alert_read", target=campus_id or "enterprise-alerts")
    alerts = enterprise_pipeline.list_alerts(
        db,
        current_user,
        campus_id=campus_id,
        site_id=site_id,
        collector_id=collector_id,
        host_id=host_id,
        os_type=os_type,
        log_type=log_type,
        limit=limit,
    )
    return EnterpriseAlertResponse(count=len(alerts), alerts=[_alert_out(entry) for entry in alerts])


@router.get("/events/search", response_model=EnterpriseSearchResponse)
def search_enterprise_events(
    q: str | None = None,
    campus_id: str | None = None,
    site_id: str | None = None,
    collector_id: str | None = None,
    host_id: str | None = None,
    os_type: str | None = None,
    log_type: str | None = None,
    status: str | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _require_role(current_user, READ_ROLES, db=db, action="enterprise_event_search", target=q or campus_id or "enterprise-events")
    results = enterprise_pipeline.search_events(
        db,
        current_user,
        query=q,
        campus_id=campus_id,
        site_id=site_id,
        collector_id=collector_id,
        host_id=host_id,
        os_type=os_type,
        log_type=log_type,
        status=status,
        limit=limit,
    )
    return EnterpriseSearchResponse(count=len(results), results=[_event_out(entry) for entry in results])


@router.get("/raw-archives", response_model=RawArchiveResponse)
def list_raw_archives(
    campus_id: str | None = None,
    site_id: str | None = None,
    collector_id: str | None = None,
    host_id: str | None = None,
    agent_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="enterprise_raw_archive_read", target=campus_id or "raw-archives")
    archives = enterprise_pipeline.list_raw_archives(
        db,
        current_user,
        campus_id=campus_id,
        site_id=site_id,
        collector_id=collector_id,
        host_id=host_id,
        agent_id=agent_id,
        limit=limit,
    )
    return RawArchiveResponse(count=len(archives), archives=[_archive_out(archive) for archive in archives])


@router.get("/collectors", response_model=list[CollectorOut])
def get_collectors(
    campus_id: str | None = None,
    site_id: str | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    _require_role(current_user, READ_ROLES, db=db, action="collector_read", target=campus_id or "collectors")
    collectors = enterprise_pipeline.list_collectors(db, current_user, campus_id=campus_id, site_id=site_id)
    return [_collector_out(item) for item in collectors]
