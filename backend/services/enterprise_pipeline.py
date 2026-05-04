from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import uuid
from pathlib import Path

from sqlalchemy import or_
from sqlalchemy.orm import Query, Session

from config import (
    COLLECTOR_SHARED_TOKEN,
    COLLECTOR_SPOOL_DIR,
    ENTERPRISE_DETECT_ONLY,
    ENTERPRISE_ENROLLMENT_TOKEN,
)
from database.models import (
    AgentStatus,
    Campus,
    Collector,
    HostAsset,
    HostGroup,
    LogEntry,
    Organization,
    RawArchive,
    RawLog,
    Site,
)
from engine.central_engine import engine as central_engine
from utils.security import generate_secret_token, hash_token
from utils.time import utc_now


log = logging.getLogger("slaid.enterprise")


def _json_dumps(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _serialise_source_health(entries: list[dict]) -> str:
    return _json_dumps(entries or [])


def _scope_query(query: Query, model, current_user) -> Query:
    campus_scope = getattr(current_user, "campus_scope", None)
    site_scope = getattr(current_user, "site_scope", None)
    if campus_scope and hasattr(model, "campus_id"):
        query = query.filter(getattr(model, "campus_id") == campus_scope)
    if site_scope and hasattr(model, "site_id"):
        query = query.filter(getattr(model, "site_id") == site_scope)
    return query


def _resolve_limit(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        if hasattr(value, "default"):
            try:
                return int(value.default)
            except (TypeError, ValueError):
                return default
        return default


class EnterprisePipeline:
    def __init__(self):
        self._spool_root = Path(COLLECTOR_SPOOL_DIR)

    def ensure_scope(
        self,
        db: Session,
        *,
        organization_id: str,
        campus_id: str,
        site_id: str | None,
        host_group_id: str | None,
    ) -> None:
        if not db.query(Organization).filter(Organization.org_id == organization_id).first():
            db.add(Organization(org_id=organization_id, name=organization_id.replace("-", " ").title()))
        if not db.query(Campus).filter(Campus.campus_id == campus_id).first():
            db.add(Campus(campus_id=campus_id, org_id=organization_id, name=campus_id.replace("-", " ").title()))
        if site_id and not db.query(Site).filter(Site.site_id == site_id).first():
            db.add(Site(site_id=site_id, campus_id=campus_id, name=site_id.replace("-", " ").title()))
        if host_group_id and not db.query(HostGroup).filter(HostGroup.host_group_id == host_group_id).first():
            db.add(HostGroup(host_group_id=host_group_id, site_id=site_id or campus_id, name=host_group_id.replace("-", " ").title()))

    def upsert_host(
        self,
        db: Session,
        *,
        host_id: str,
        hostname: str,
        os_type: str,
        campus_id: str,
        site_id: str | None,
        host_group_id: str | None,
        collector_id: str,
    ) -> HostAsset:
        host = db.query(HostAsset).filter(HostAsset.host_id == host_id).first()
        if host is None:
            host = HostAsset(
                host_id=host_id,
                hostname=hostname,
                os_type=os_type,
                campus_id=campus_id,
                site_id=site_id,
                host_group_id=host_group_id,
                collector_id=collector_id,
                last_seen=utc_now(),
            )
            db.add(host)
            return host
        host.hostname = hostname
        host.os_type = os_type
        host.campus_id = campus_id
        host.site_id = site_id
        host.host_group_id = host_group_id
        host.collector_id = collector_id
        host.last_seen = utc_now()
        host.enrollment_state = "enrolled"
        return host

    def _verify_or_create_collector(
        self,
        db: Session,
        *,
        collector_id: str,
        token: str,
        campus_id: str,
        site_id: str | None,
        source_health: list[dict] | None = None,
        capabilities: list[str] | None = None,
    ) -> Collector:
        collector = db.query(Collector).filter(Collector.collector_id == collector_id).first()
        supplied_hash = hash_token(token)
        if collector is None:
            if token != COLLECTOR_SHARED_TOKEN:
                raise ValueError("Invalid collector token")
            collector = Collector(
                collector_id=collector_id,
                name=collector_id,
                campus_id=campus_id,
                site_id=site_id,
                token_hash=supplied_hash,
                detect_only=ENTERPRISE_DETECT_ONLY,
                source_health=_serialise_source_health(source_health or []),
                capabilities=_json_dumps(capabilities or []),
                last_seen=utc_now(),
                last_batch_at=utc_now(),
            )
            db.add(collector)
            return collector
        if collector.token_hash and collector.token_hash != supplied_hash:
            raise ValueError("Invalid collector token")
        collector.campus_id = campus_id
        collector.site_id = site_id
        collector.status = "active"
        collector.detect_only = ENTERPRISE_DETECT_ONLY
        collector.source_health = _serialise_source_health(source_health or [])
        if capabilities is not None:
            collector.capabilities = _json_dumps(capabilities)
        collector.last_seen = utc_now()
        return collector

    def enroll_agent(self, db: Session, payload) -> tuple[AgentStatus, str]:
        if payload.enrollment_token != ENTERPRISE_ENROLLMENT_TOKEN:
            raise ValueError("Invalid enrollment token")

        self.ensure_scope(
            db,
            organization_id=payload.organization_id,
            campus_id=payload.campus_id,
            site_id=payload.site_id,
            host_group_id=payload.host_group_id,
        )
        self._verify_or_create_collector(
            db,
            collector_id=payload.collector_id,
            token=COLLECTOR_SHARED_TOKEN,
            campus_id=payload.campus_id,
            site_id=payload.site_id,
        )
        self.upsert_host(
            db,
            host_id=payload.host_id,
            hostname=payload.hostname,
            os_type=payload.os_type,
            campus_id=payload.campus_id,
            site_id=payload.site_id,
            host_group_id=payload.host_group_id,
            collector_id=payload.collector_id,
        )

        agent = db.query(AgentStatus).filter(AgentStatus.name == payload.agent_id).first()
        secret = (payload.agent_secret or "").strip() or generate_secret_token()
        if agent is None:
            agent = AgentStatus(
                name=payload.agent_id,
                role="enterprise_agent",
                status="active",
                host=payload.hostname,
                token_hash=hash_token(secret),
                started_at=utc_now(),
            )
            db.add(agent)
        else:
            agent.token_hash = hash_token(secret)
        agent.host = payload.hostname
        agent.campus_id = payload.campus_id
        agent.site_id = payload.site_id
        agent.host_id = payload.host_id
        agent.host_group_id = payload.host_group_id
        agent.collector_id = payload.collector_id
        agent.os_type = payload.os_type
        agent.agent_version = payload.agent_version
        agent.enrollment_state = "enrolled"
        agent.source_health = _serialise_source_health([entry.model_dump() for entry in payload.source_health])
        agent.capabilities = _json_dumps(payload.capabilities)
        agent.detect_only = ENTERPRISE_DETECT_ONLY
        agent.last_seen = utc_now()
        agent.last_heartbeat = utc_now()
        agent.last_error = None
        log.info(
            "📡 Enrolled enterprise agent %s host=%s campus=%s site=%s collector=%s",
            payload.agent_id,
            payload.hostname,
            payload.campus_id,
            payload.site_id or "-",
            payload.collector_id,
        )
        return agent, secret

    def verify_agent(self, db: Session, agent_id: str, token: str) -> AgentStatus:
        agent = db.query(AgentStatus).filter(AgentStatus.name == agent_id).first()
        if agent is None:
            raise ValueError("Unknown agent")
        if not agent.token_hash or agent.token_hash != hash_token(token):
            raise ValueError("Invalid agent token")
        return agent

    def heartbeat_agent(self, db: Session, agent_id: str, payload) -> AgentStatus:
        agent = self.verify_agent(db, agent_id, payload.token)
        agent.last_seen = utc_now()
        agent.last_heartbeat = utc_now()
        agent.events_proc = max(agent.events_proc or 0, payload.events_proc)
        agent.last_error = payload.last_error
        agent.status = "error" if payload.last_error else "active"
        if payload.collector_id:
            agent.collector_id = payload.collector_id
        if payload.source_health:
            agent.source_health = _serialise_source_health([entry.model_dump() for entry in payload.source_health])
        if payload.last_checkpoint:
            agent.last_checkpoint = payload.last_checkpoint if isinstance(payload.last_checkpoint, str) else _json_dumps(payload.last_checkpoint)
        return agent

    def _write_spool_file(self, collector_id: str, batch_payload: dict, sequence_seed: str) -> Path:
        spool_dir = self._spool_root / collector_id
        spool_dir.mkdir(parents=True, exist_ok=True)
        spool_path = spool_dir / f"{sequence_seed}.json"
        spool_path.write_text(_json_dumps(batch_payload), encoding="utf-8")
        return spool_path

    def _build_archive(self, collector_id: str, request_payload) -> tuple[str, bytes, str]:
        archive_id = f"arch-{uuid.uuid4().hex}"
        archive_body = {
            "collector_id": collector_id,
            "campus_id": request_payload.campus_id,
            "site_id": request_payload.site_id,
            "replay": request_payload.replay,
            "events": [event.model_dump() for event in request_payload.events],
        }
        payload = gzip.compress(_json_dumps(archive_body).encode("utf-8"))
        checksum = hashlib.sha256(payload).hexdigest()
        return archive_id, payload, checksum

    def ingest_collector_batch(self, db: Session, collector_id: str, payload) -> tuple[int, int, RawArchive, str]:
        collector = self._verify_or_create_collector(
            db,
            collector_id=collector_id,
            token=payload.collector_token,
            campus_id=payload.campus_id,
            site_id=payload.site_id,
            source_health=[entry.model_dump() for entry in payload.source_health],
            capabilities=["disk_spool", "postgres_archive", "detect_only"],
        )
        sequence_seed = f"{utc_now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:12]}"
        spool_path = self._write_spool_file(collector_id, payload.model_dump(), sequence_seed)
        archive_id, archive_payload, checksum = self._build_archive(collector_id, payload)

        first_event = payload.events[0] if payload.events else None
        archive = RawArchive(
            archive_id=archive_id,
            collector_id=collector_id,
            agent_name=first_event.agent_id if first_event else collector_id,
            host_id=first_event.host_id if first_event else None,
            campus_id=payload.campus_id,
            site_id=payload.site_id,
            first_event_at=payload.first_event_time or (first_event.event_time if first_event else None),
            last_event_at=payload.last_event_time or (payload.events[-1].event_time if payload.events else None),
            record_count=len(payload.events),
            compression=payload.compression,
            checksum=checksum,
            replay=payload.replay,
            payload=archive_payload,
        )
        db.add(archive)

        collector.last_seen = utc_now()
        collector.last_batch_at = utc_now()
        collector.source_health = _serialise_source_health([entry.model_dump() for entry in payload.source_health])
        collector.spool_depth = max(collector.spool_depth or 0, 1)

        translated_events: list[dict] = []
        for event in payload.events:
            translated_events.append(
                {
                    "timestamp": event.event_time or event.ingest_time,
                    "log_type": event.source_type,
                    "source": event.source_path or event.source_type,
                    "content": event.raw_payload,
                    "content_hash": event.payload_sha256,
                    "ip": event.ip,
                    "campus_id": event.campus_id,
                    "site_id": event.site_id,
                    "host_id": event.host_id,
                    "collector_id": event.collector_id,
                    "os_type": event.os_type,
                    "sequence": event.sequence,
                    "checkpoint": event.checkpoint,
                    "archive_id": archive_id,
                    "agent_version": event.agent_version,
                }
            )
            agent = db.query(AgentStatus).filter(AgentStatus.name == event.agent_id).first()
            if agent is not None:
                agent.campus_id = event.campus_id
                agent.site_id = event.site_id
                agent.host_id = event.host_id
                agent.collector_id = event.collector_id
                agent.os_type = event.os_type
                agent.agent_version = event.agent_version
                agent.enrollment_state = "enrolled"
                agent.detect_only = ENTERPRISE_DETECT_ONLY
                agent.last_ingest = utc_now()
                agent.last_seen = utc_now()
                agent.last_checkpoint = event.checkpoint
            host = db.query(HostAsset).filter(HostAsset.host_id == event.host_id).first()
            if host is not None:
                host.collector_id = event.collector_id
                host.os_type = event.os_type
                host.campus_id = event.campus_id
                host.site_id = event.site_id
                host.last_seen = utc_now()

        accepted, alerts_created = central_engine.ingest_logs(
            translated_events,
            first_event.agent_id if first_event else collector_id,
            first_event.host_id if first_event else collector_id,
            db=db,
        )

        try:
            os.remove(spool_path)
            collector.spool_depth = 0
        except OSError:
            collector.spool_depth = 1

        log.info(
            "📦 Ingested collector batch %s from %s (%d event(s), alerts=%d, spool=%s)",
            archive_id,
            collector_id,
            accepted,
            alerts_created,
            spool_path,
        )

        return accepted, alerts_created, archive, str(spool_path)

    def search_events(self, db: Session, current_user, **filters):
        query = db.query(LogEntry).outerjoin(RawLog, RawLog.id == LogEntry.raw_id)
        query = _scope_query(query, LogEntry, current_user)

        if filters.get("campus_id"):
            query = query.filter(LogEntry.campus_id == filters["campus_id"])
        if filters.get("site_id"):
            query = query.filter(LogEntry.site_id == filters["site_id"])
        if filters.get("collector_id"):
            query = query.filter(LogEntry.collector_id == filters["collector_id"])
        if filters.get("host_id"):
            query = query.filter(LogEntry.host_id == filters["host_id"])
        if filters.get("os_type"):
            query = query.filter(LogEntry.os_type == filters["os_type"])
        if filters.get("log_type"):
            query = query.filter(LogEntry.log_type == filters["log_type"])
        if filters.get("status"):
            query = query.filter(LogEntry.status == filters["status"])
        if filters.get("query"):
            term = f"%{filters['query']}%"
            query = query.filter(
                or_(
                    LogEntry.ip.ilike(term),
                    LogEntry.event.ilike(term),
                    LogEntry.reason.ilike(term),
                    LogEntry.source.ilike(term),
                    RawLog.content.ilike(term),
                )
            )
        return query.order_by(LogEntry.id.desc()).limit(_resolve_limit(filters.get("limit"), 200)).all()

    def list_alerts(self, db: Session, current_user, **filters):
        filters = dict(filters)
        filters["status"] = "Attack"
        query = db.query(LogEntry).filter(LogEntry.status == "Attack")
        query = _scope_query(query, LogEntry, current_user)
        if filters.get("campus_id"):
            query = query.filter(LogEntry.campus_id == filters["campus_id"])
        if filters.get("site_id"):
            query = query.filter(LogEntry.site_id == filters["site_id"])
        if filters.get("collector_id"):
            query = query.filter(LogEntry.collector_id == filters["collector_id"])
        if filters.get("host_id"):
            query = query.filter(LogEntry.host_id == filters["host_id"])
        if filters.get("os_type"):
            query = query.filter(LogEntry.os_type == filters["os_type"])
        if filters.get("log_type"):
            query = query.filter(LogEntry.log_type == filters["log_type"])
        return query.order_by(LogEntry.id.desc()).limit(_resolve_limit(filters.get("limit"), 100)).all()

    def list_raw_archives(self, db: Session, current_user, **filters):
        query = db.query(RawArchive)
        query = _scope_query(query, RawArchive, current_user)
        if filters.get("campus_id"):
            query = query.filter(RawArchive.campus_id == filters["campus_id"])
        if filters.get("site_id"):
            query = query.filter(RawArchive.site_id == filters["site_id"])
        if filters.get("collector_id"):
            query = query.filter(RawArchive.collector_id == filters["collector_id"])
        if filters.get("host_id"):
            query = query.filter(RawArchive.host_id == filters["host_id"])
        if filters.get("agent_id"):
            query = query.filter(RawArchive.agent_name == filters["agent_id"])
        return query.order_by(RawArchive.created_at.desc()).limit(_resolve_limit(filters.get("limit"), 100)).all()

    def list_collectors(self, db: Session, current_user, **filters):
        query = db.query(Collector)
        query = _scope_query(query, Collector, current_user)
        if filters.get("campus_id"):
            query = query.filter(Collector.campus_id == filters["campus_id"])
        if filters.get("site_id"):
            query = query.filter(Collector.site_id == filters["site_id"])
        return query.order_by(Collector.collector_id.asc()).all()


enterprise_pipeline = EnterprisePipeline()
