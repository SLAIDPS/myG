# ─────────────────────────────────────────────
#  SLAID — Central Engine
# ─────────────────────────────────────────────
"""
The Central Engine is the heart of SLAID.

Responsibilities:
  1. Own and run all registered agents (simulator, ML detector, rule engine)
  2. Process each raw event through both detection layers
  3. Persist log entries to the database
  4. Auto-block IPs whose threat score crosses a hard threshold
  5. Maintain agent health records in the database
  6. Run on a background asyncio loop so it never blocks the API
"""

import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from agents.detection_agent import DetectionAgent
from agents.traffic_simulator import TrafficSimulator
from engine.log_parser import normalise_log
from engine.rule_engine import RuleEngine
from database.db import SessionLocal
from database.models import LogEntry, BlockedIP, AgentStatus, RawLog, Command
from config import (
    AUTO_BLOCK_DURATION_MINUTES,
    TRAFFIC_INTERVAL_SEC,
    TRAFFIC_BURST_SIZE,
    THREAT_THRESHOLD,
    MAX_LOGS_IN_MEMORY,
    NORMAL_LOG_RETENTION_MINUTES,
    RAW_LOG_RETENTION_MINUTES,
    ENABLE_SIMULATOR,
)
from utils.live_events import publish_dashboard_refresh
from utils.time import utc_now

log = logging.getLogger("slaid.engine")

# Auto-block threshold (stricter than alert threshold)
AUTO_BLOCK_THRESHOLD = 0.85
INTERNAL_HEARTBEAT_INTERVAL_SEC = 10.0
BENIGN_EVENT_LABELS = {
    "Auth Success",
    "Auth Log Activity",
    "Web Log Activity",
    "System Log Activity",
    "Audit Log Activity",
    "Generic Log Activity",
    "Windows Log Activity",
}


class CentralEngine:
    """
    Singleton orchestrator.  Call `start()` once on application startup.
    """

    def __init__(self):
        self._running   = False
        self._task:     asyncio.Task | None = None

        # ── Sub-components ────────────────────
        self.simulator  = TrafficSimulator()
        self.ml_agent   = DetectionAgent()
        self.rule_engine = RuleEngine()

        # ── Counters ──────────────────────────
        self.total_processed = 0
        self.total_attacks   = 0
        self.total_blocked   = 0

        log.info("⚙️  Central Engine initialised")

    @property
    def running(self) -> bool:
        return self._running

    # ── Lifecycle ────────────────────────────

    async def start(self):
        if self._running:
            return
        self._running = True
        self._register_agents()
        self._task = asyncio.create_task(self._run_loop())
        if ENABLE_SIMULATOR:
            log.info("🚀 Central Engine started with simulator every %.1fs", TRAFFIC_INTERVAL_SEC)
        else:
            log.info(
                "🚀 Central Engine started in ingestion mode (simulator disabled, internal heartbeats every %.1fs)",
                INTERNAL_HEARTBEAT_INTERVAL_SEC,
            )

    async def stop(self):
        self._running = False
        if self._task:
            self._task.cancel()
        log.info("🛑 Central Engine stopped")

    # ── Main loop ────────────────────────────

    async def _run_loop(self):
        while self._running:
            try:
                if ENABLE_SIMULATOR:
                    await self._tick()
                else:
                    self._refresh_internal_agents()
            except Exception as exc:
                log.exception("Engine tick error: %s", exc)
            await asyncio.sleep(TRAFFIC_INTERVAL_SEC if ENABLE_SIMULATOR else INTERNAL_HEARTBEAT_INTERVAL_SEC)

    async def _tick(self):
        """One monitoring cycle: generate → detect → persist → auto-block."""
        events = self.simulator.generate_burst(TRAFFIC_BURST_SIZE)
        db     = SessionLocal()
        try:
            for raw in events:
                entry = self.analyse_event(raw)
                db.add(entry)
                self.total_processed += 1

                if entry.status == "Attack":
                    self.total_attacks += 1
                    await self._maybe_auto_block(raw.get("ip"), entry.score, db, agent_name=raw.get("agent_name"), host=raw.get("host"))

            db.commit()
            self._prune_old_logs(db)
            self._prune_raw_logs(db)
            self._heartbeat(db)
            db.commit()
            publish_dashboard_refresh("engine", mode="simulator", total_processed=self.total_processed, total_attacks=self.total_attacks)
        finally:
            db.close()

    # ── Event processing pipeline ─────────────

    def analyse_event(
        self,
        raw: dict,
        raw_record: RawLog | None = None,
        db: Session | None = None,
    ) -> LogEntry:
        """
        Pipeline:
          raw event  →  rule engine  →  ML agent
                     →  correlate  →  classify  →  LogEntry
        """
        rule_result = self.rule_engine.evaluate(raw)
        ml_score = self.ml_agent.score(raw)
        correlation_result = self._correlate_event(raw, db)

        # The IsolationForest is trained on packet-like features, so for
        # clearly benign log categories we cap its influence and let the rule
        # engine decide whether the event should stay in the Normal bucket.
        if (
            raw.get("event") in BENIGN_EVENT_LABELS
            and not rule_result["triggered"]
            and correlation_result["reason"] == "clean"
        ):
            ml_score = min(ml_score, 0.35)

        combined_score = max(
            ml_score,
            rule_result["score_bump"],
            correlation_result["score_bump"],
        )
        final_score = round(min(combined_score, 1.0), 3)
        status = "Attack" if final_score >= THREAT_THRESHOLD else "Normal"
        reason_parts = [
            part for part in [
                rule_result["reason"] if rule_result["reason"] != "clean" else "",
                correlation_result["reason"] if correlation_result["reason"] != "clean" else "",
            ] if part
        ]
        reason = "; ".join(reason_parts) if reason_parts else "clean"

        return LogEntry(
            time      = utc_now().strftime("%H:%M:%S"),
            ip        = raw.get("ip") or "unknown",
            event     = raw.get("event") or raw.get("log_type", "Log Event"),
            score     = final_score,
            status    = status,
            source_timestamp = raw.get("timestamp"),
            protocol  = raw.get("protocol"),
            dest_port = raw.get("dest_port"),
            pkt_size  = raw.get("pkt_size"),
            flagged   = rule_result["triggered"],
            log_type  = raw.get("log_type"),
            agent_name = raw.get("agent_name") or (raw_record.agent_name if raw_record else None),
            source    = raw.get("source"),
            host      = raw.get("host"),
            raw_id    = raw_record.id if raw_record else None,
            reason    = reason,
            campus_id = raw.get("campus_id"),
            site_id = raw.get("site_id"),
            host_id = raw.get("host_id"),
            collector_id = raw.get("collector_id"),
            os_type = raw.get("os_type"),
            sequence = raw.get("sequence"),
            checkpoint = raw.get("checkpoint"),
            archive_id = raw.get("archive_id"),
        )

    def ingest_logs(self, logs: list[dict], agent_name: str, host: str, db: Session | None = None) -> tuple[int, int]:
        """
        Persist raw logs, analyse them, and return (accepted_logs, alerts_created).
        """
        owns_session = db is None
        if db is None:
            db = SessionLocal()
        accepted_logs = 0
        alerts_created = 0
        try:
            for item in logs:
                duplicate_query = db.query(RawLog).filter(RawLog.agent_name == agent_name)
                if item.get("sequence") is not None:
                    duplicate_query = duplicate_query.filter(
                        RawLog.sequence == item.get("sequence"),
                        RawLog.source == item.get("source"),
                    )
                    if item.get("checkpoint"):
                        duplicate_query = duplicate_query.filter(RawLog.checkpoint == item.get("checkpoint"))
                else:
                    duplicate_query = duplicate_query.filter(
                        RawLog.source == item.get("source"),
                        RawLog.content_hash == item["content_hash"],
                    )
                    if item.get("timestamp"):
                        duplicate_query = duplicate_query.filter(RawLog.source_timestamp == item.get("timestamp"))
                    else:
                        duplicate_query = duplicate_query.filter(RawLog.source_timestamp.is_(None))
                duplicate = duplicate_query.first()
                if duplicate:
                    continue

                raw_record = RawLog(
                    agent_name=agent_name,
                    host=host,
                    log_type=item["log_type"],
                    source=item.get("source"),
                    source_timestamp=item.get("timestamp"),
                    ip=item.get("ip"),
                    content=item["content"],
                    content_hash=item["content_hash"],
                    campus_id=item.get("campus_id"),
                    site_id=item.get("site_id"),
                    host_id=item.get("host_id"),
                    collector_id=item.get("collector_id"),
                    os_type=item.get("os_type"),
                    sequence=item.get("sequence"),
                    checkpoint=item.get("checkpoint"),
                    archive_id=item.get("archive_id"),
                )
                db.add(raw_record)
                db.flush()

                analysed = self._normalise_ingested_log(item, host)
                analysed["timestamp"] = item.get("timestamp")
                analysed["agent_name"] = agent_name
                entry = self.analyse_event(analysed, raw_record, db)
                db.add(entry)
                raw_record.processed = True

                accepted_logs += 1
                self.total_processed += 1
                if entry.status == "Attack":
                    self.total_attacks += 1
                    alerts_created += 1
                    if entry.ip and entry.ip != "unknown":
                        self._maybe_auto_block_sync(entry.ip, entry.score, db, agent_name=agent_name, host=host)

            self._prune_old_logs(db)
            self._prune_normal_logs(db)
            self._prune_raw_logs(db)
            self._heartbeat(db)
            if owns_session:
                db.commit()
            if accepted_logs or alerts_created:
                log.info(
                    "📥 Ingested %d log(s) from %s on %s (alerts=%d)",
                    accepted_logs,
                    agent_name,
                    host,
                    alerts_created,
                )
            return accepted_logs, alerts_created
        finally:
            if owns_session:
                db.close()

    # ── Auto-blocking ─────────────────────────

    async def _maybe_auto_block(self, ip: str, score: float, db: Session, agent_name: str | None = None, host: str | None = None):
        if score < AUTO_BLOCK_THRESHOLD:
            return
        already = db.query(BlockedIP).filter(BlockedIP.ip == ip, BlockedIP.active == True).first()
        if already:
            return

        expires_at = None
        try:
            if AUTO_BLOCK_DURATION_MINUTES and int(AUTO_BLOCK_DURATION_MINUTES) > 0:
                expires_at = utc_now() + timedelta(minutes=int(AUTO_BLOCK_DURATION_MINUTES))
        except Exception:
            expires_at = None

        details = self._auto_block_details(
            score=score,
            agent_name=agent_name,
            host=host,
            expires_at=expires_at,
        )
        block = BlockedIP(
            ip=ip,
            reason=f"Auto-blocked by engine (score={score:.3f})",
            active=True,
            agent_name=agent_name,
            host=host,
            source="engine",
            block_type="auto",
            created_by="engine",
            expires_at=expires_at,
            details=details,
        )
        db.add(block)
        self.total_blocked += 1
        log.warning("🤖 Auto-blocked %s  (score=%.3f)", ip, score)

        # If we know which agent is responsible, queue a block command for it
        if agent_name:
            agent = db.query(AgentStatus).filter(AgentStatus.name == agent_name).first()
            if agent:
                cmd = Command(
                    agent_name=agent.name,
                    host=agent.host,
                    action="block_ip",
                    target=ip,
                    payload=f"iptables -A INPUT -s {ip} -j DROP",
                    created_by="engine",
                    reason=f"Auto-block (score={score:.3f})",
                    source="engine",
                    correlation_id=str(uuid.uuid4()),
                )
                db.add(cmd)

    def _maybe_auto_block_sync(self, ip: str, score: float, db: Session, agent_name: str | None = None, host: str | None = None):
        if score < AUTO_BLOCK_THRESHOLD:
            return
        already = db.query(BlockedIP).filter(BlockedIP.ip == ip, BlockedIP.active == True).first()
        if already:
            return

        expires_at = None
        if AUTO_BLOCK_DURATION_MINUTES and int(AUTO_BLOCK_DURATION_MINUTES) > 0:
            expires_at = utc_now() + timedelta(minutes=int(AUTO_BLOCK_DURATION_MINUTES))
        else:
            expires_at = None

        details = self._auto_block_details(
            score=score,
            agent_name=agent_name,
            host=host,
            expires_at=expires_at,
        )
        block = BlockedIP(
            ip=ip,
            reason=f"Auto-blocked by engine (score={score:.3f})",
            active=True,
            agent_name=agent_name,
            host=host,
            source="engine",
            block_type="auto",
            created_by="engine",
            expires_at=expires_at,
            details=details,
        )
        db.add(block)
        self.total_blocked += 1
        log.warning("🤖 Auto-blocked %s  (score=%.3f)", ip, score)

        if agent_name:
            agent = db.query(AgentStatus).filter(AgentStatus.name == agent_name).first()
            if agent:
                cmd = Command(
                    agent_name=agent.name,
                    host=agent.host,
                    action="block_ip",
                    target=ip,
                    payload=f"iptables -A INPUT -s {ip} -j DROP",
                    created_by="engine",
                    reason=f"Auto-block (score={score:.3f})",
                    source="engine",
                    correlation_id=str(uuid.uuid4()),
                )
                db.add(cmd)

    def _auto_block_details(
        self,
        *,
        score: float,
        agent_name: str | None,
        host: str | None,
        expires_at: datetime | None,
    ) -> str:
        payload = {
            "score": round(score, 3),
            "reason": f"Auto-blocked by engine (score={score:.3f})",
            "agent_name": agent_name,
            "host": host,
            "source": "engine",
            "block_type": "auto",
            "created_by": "engine",
            "duration_minutes": AUTO_BLOCK_DURATION_MINUTES if AUTO_BLOCK_DURATION_MINUTES > 0 else None,
            "expires_at": expires_at.isoformat() if expires_at else None,
        }
        return json.dumps({key: value for key, value in payload.items() if value is not None}, sort_keys=True, separators=(",", ":"))

    # ── Log pruning ───────────────────────────

    def _prune_old_logs(self, db: Session):
        total = db.query(LogEntry).count()
        excess = total - MAX_LOGS_IN_MEMORY
        if excess <= 0:
            return
        # Delete oldest rows
        oldest_ids = (
            db.query(LogEntry.id)
            .order_by(LogEntry.id.asc())
            .limit(excess)
            .subquery()
        )
        db.query(LogEntry).filter(LogEntry.id.in_(oldest_ids)).delete(
            synchronize_session=False
        )

    def _prune_normal_logs(self, db: Session):
        """
        Keep normal logs only for a short buffer window on small-scale deployments.
        """
        cutoff = utc_now() - timedelta(minutes=NORMAL_LOG_RETENTION_MINUTES)
        for entry in db.query(LogEntry).filter(LogEntry.status == "Normal").all():
            created_at = entry.created_at
            if created_at is None:
                continue
            if created_at.tzinfo is None:
                created_at = created_at.replace(tzinfo=UTC)
            if created_at < cutoff:
                db.delete(entry)

    def _prune_raw_logs(self, db: Session):
        if RAW_LOG_RETENTION_MINUTES <= 0:
            return
        cutoff = utc_now() - timedelta(minutes=RAW_LOG_RETENTION_MINUTES)
        for raw in db.query(RawLog).filter(RawLog.processed == True).all():
            received_at = raw.received_at
            if received_at is None:
                continue
            if received_at.tzinfo is None:
                received_at = received_at.replace(tzinfo=UTC)
            if received_at < cutoff:
                db.delete(raw)

    # ── Agent registration / heartbeat ────────

    def _register_agents(self):
        db = SessionLocal()
        try:
            agent_defs = [
                ("traffic_simulator",  "traffic_monitor",   "active"),
                ("ml_detection_agent", "anomaly_detector",  "active"),
                ("rule_engine",        "signature_detector","active"),
                ("central_engine",     "orchestrator",      "active"),
            ]
            for name, role, status in agent_defs:
                existing = db.query(AgentStatus).filter(AgentStatus.name == name).first()
                if existing:
                    existing.status    = status
                    existing.last_seen = utc_now()
                    existing.last_heartbeat = utc_now()
                    existing.started_at = existing.started_at or utc_now()
                else:
                    db.add(AgentStatus(name=name, role=role, status=status, last_heartbeat=utc_now(), started_at=utc_now()))
            db.commit()
            log.info("📋 Registered %d agents in database", len(agent_defs))
        finally:
            db.close()

    def _heartbeat(self, db: Session):
        """Update agent last_seen & events_proc counters."""
        try:
            simulator_agent = db.query(AgentStatus).filter(
                AgentStatus.name == "traffic_simulator"
            ).first()
            if simulator_agent:
                simulator_agent.last_seen = utc_now()
                simulator_agent.last_heartbeat = utc_now()
                simulator_agent.events_proc = self.simulator.total_generated
                simulator_agent.heartbeat_count = (simulator_agent.heartbeat_count or 0) + 1

            rule_agent = db.query(AgentStatus).filter(
                AgentStatus.name == "rule_engine"
            ).first()
            if rule_agent:
                rule_agent.last_seen = utc_now()
                rule_agent.last_heartbeat = utc_now()
                rule_agent.events_proc = self.rule_engine.total_evaluated
                rule_agent.heartbeat_count = (rule_agent.heartbeat_count or 0) + 1

            agent = db.query(AgentStatus).filter(
                AgentStatus.name == "central_engine"
            ).first()
            if agent:
                agent.last_seen   = utc_now()
                agent.last_heartbeat = utc_now()
                agent.events_proc = self.total_processed
                agent.heartbeat_count = (agent.heartbeat_count or 0) + 1

            ml_agent = db.query(AgentStatus).filter(
                AgentStatus.name == "ml_detection_agent"
            ).first()
            if ml_agent:
                ml_agent.last_seen   = utc_now()
                ml_agent.last_heartbeat = utc_now()
                ml_agent.events_proc = self.ml_agent._total_seen
                ml_agent.heartbeat_count = (ml_agent.heartbeat_count or 0) + 1
        except Exception:
            pass  # non-critical

    def _refresh_internal_agents(self):
        db = SessionLocal()
        try:
            self._heartbeat(db)
            db.commit()
            publish_dashboard_refresh("agents", mode="internal_heartbeat")
        finally:
            db.close()

    def _normalise_ingested_log(self, item: dict, host: str) -> dict:
        return normalise_log(item, host)

    def _correlate_event(self, raw: dict, db: Session | None) -> dict:
        if db is None:
            return {"score_bump": 0.0, "reason": "clean"}

        ip = raw.get("ip")
        host = raw.get("host")
        event = raw.get("event", "")
        log_type = raw.get("log_type", "")
        reasons = []
        score_bump = 0.0

        if ip and ip != "unknown":
            recent_same_ip = (
                db.query(LogEntry)
                .filter(LogEntry.ip == ip)
                .order_by(LogEntry.id.desc())
                .limit(20)
                .all()
            )

            auth_failures = [
                entry for entry in recent_same_ip
                if entry.log_type == "auth" and entry.event in {"SSH Brute Force", "Login Brute Force"}
            ]
            if log_type == "auth" and event in {"SSH Brute Force", "Login Brute Force"} and len(auth_failures) >= 2:
                reasons.append(f"Correlated repeated auth failures from {ip}")
                score_bump = max(score_bump, 0.90)

            web_exploits = [
                entry for entry in recent_same_ip
                if entry.log_type == "web" and entry.status == "Attack"
            ]
            if log_type == "web" and event in {"SQL Injection", "XSS Attempt", "Directory Traversal", "Command Injection"} and len(web_exploits) >= 1:
                reasons.append(f"Correlated repeated web exploit activity from {ip}")
                score_bump = max(score_bump, 0.88)

            if log_type == "audit":
                recent_auth_or_web = [
                    entry for entry in recent_same_ip
                    if entry.log_type in {"auth", "web"} and entry.status == "Attack"
                ]
                if recent_auth_or_web:
                    reasons.append(f"Cross-source escalation on {ip}")
                    score_bump = max(score_bump, 0.93)

        if host:
            recent_host_attacks = (
                db.query(LogEntry)
                .filter(LogEntry.host == host, LogEntry.status == "Attack")
                .order_by(LogEntry.id.desc())
                .limit(20)
                .all()
            )
            seen_types = {entry.log_type for entry in recent_host_attacks if entry.log_type}
            suspicious_audit_events = {
                "Reverse Shell",
                "Privilege Escalation Attempt",
                "Exploit Attempt",
            }
            if log_type == "audit" and event in suspicious_audit_events and {"auth", "web"} & seen_types:
                reasons.append(f"Host-level multi-stage attack pattern on {host}")
                score_bump = max(score_bump, 0.95)

        return {
            "score_bump": score_bump,
            "reason": "; ".join(reasons) if reasons else "clean",
        }


# ── Module-level singleton ────────────────────
engine = CentralEngine()
