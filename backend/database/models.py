# ─────────────────────────────────────────────
#  SLAID — SQLAlchemy ORM Models
# ─────────────────────────────────────────────

import uuid

from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, Text, UniqueConstraint, LargeBinary
from database.db import Base
from utils.time import utc_now


class LogEntry(Base):
    """
    Each row represents one network event that has been inspected by SLAID.
    """
    __tablename__ = "logs"

    id        = Column(Integer, primary_key=True, index=True)
    time      = Column(String, nullable=False)          # HH:MM:SS string for chart grouping
    ip        = Column(String, nullable=False, index=True)
    event     = Column(String, nullable=False)
    score     = Column(Float, nullable=False, default=0.0)   # 0.0–1.0 threat score
    status    = Column(String, nullable=False, default="Normal")  # "Attack" | "Normal"
    protocol  = Column(String, nullable=True)           # TCP / UDP / ICMP
    dest_port = Column(Integer, nullable=True)
    pkt_size  = Column(Integer, nullable=True)
    flagged   = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    source_timestamp = Column(String, nullable=True)
    log_type   = Column(String, nullable=True)
    agent_name = Column(String, nullable=True, index=True)
    source     = Column(String, nullable=True)
    host       = Column(String, nullable=True)
    raw_id     = Column(Integer, nullable=True, index=True)
    reason     = Column(String, nullable=True)
    review_status = Column(String, nullable=False, default="new", index=True)
    feedback_label = Column(String, nullable=True)
    reviewer_note = Column(Text, nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    campus_id = Column(String, nullable=True, index=True)
    site_id = Column(String, nullable=True, index=True)
    host_id = Column(String, nullable=True, index=True)
    collector_id = Column(String, nullable=True, index=True)
    os_type = Column(String, nullable=True, index=True)
    sequence = Column(Integer, nullable=True, index=True)
    checkpoint = Column(String, nullable=True)
    archive_id = Column(String, nullable=True, index=True)


class BlockedIP(Base):
    """
    Table of IPs that have been manually or automatically blocked.
    """
    __tablename__ = "blocked_ips"

    id         = Column(Integer, primary_key=True, index=True)
    ip         = Column(String, nullable=False, unique=True, index=True)
    reason     = Column(String, nullable=True)
    blocked_at = Column(DateTime(timezone=True), default=utc_now)
    active     = Column(Boolean, default=True)
    agent_name = Column(String, nullable=True, index=True)
    host       = Column(String, nullable=True, index=True)
    source     = Column(String, nullable=False, default="dashboard")
    block_type = Column(String, nullable=False, default="manual")
    created_by = Column(String, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    released_at = Column(DateTime(timezone=True), nullable=True)
    release_reason = Column(Text, nullable=True)
    details    = Column(Text, nullable=True)


class AgentStatus(Base):
    """
    Tracks the state of each monitoring agent registered in the system.
    """
    __tablename__ = "agents"

    id          = Column(Integer, primary_key=True, index=True)
    name        = Column(String, nullable=False, unique=True)
    role        = Column(String, nullable=False)   # e.g. "traffic_monitor", "ml_detector"
    status      = Column(String, default="active") # "active" | "idle" | "error"
    last_seen   = Column(DateTime(timezone=True), default=utc_now)
    events_proc = Column(Integer, default=0)        # cumulative events processed
    host        = Column(String, nullable=True)
    token_hash  = Column(String, nullable=True)
    revoked_at  = Column(DateTime(timezone=True), nullable=True)
    secret_rotated_at = Column(DateTime(timezone=True), nullable=True)
    last_error  = Column(String, nullable=True)
    last_heartbeat = Column(DateTime(timezone=True), nullable=True)
    heartbeat_count = Column(Integer, default=0)
    started_at = Column(DateTime(timezone=True), nullable=True)
    last_ingest = Column(DateTime(timezone=True), nullable=True)
    last_command_poll = Column(DateTime(timezone=True), nullable=True)
    campus_id = Column(String, nullable=True, index=True)
    site_id = Column(String, nullable=True, index=True)
    host_id = Column(String, nullable=True, index=True)
    host_group_id = Column(String, nullable=True, index=True)
    collector_id = Column(String, nullable=True, index=True)
    os_type = Column(String, nullable=True, index=True)
    agent_version = Column(String, nullable=True)
    enrollment_state = Column(String, nullable=True, default="legacy")
    source_health = Column(Text, nullable=True)
    last_checkpoint = Column(Text, nullable=True)
    capabilities = Column(Text, nullable=True)
    detect_only = Column(Boolean, default=True)


class RawLog(Base):
    """
    Stores raw log messages received from agents before/alongside analysis.
    """
    __tablename__ = "raw_logs"

    id          = Column(Integer, primary_key=True, index=True)
    agent_name  = Column(String, nullable=False, index=True)
    host        = Column(String, nullable=False, index=True)
    log_type    = Column(String, nullable=False, index=True)
    source      = Column(String, nullable=True)
    source_timestamp = Column(String, nullable=True)
    ip          = Column(String, nullable=True, index=True)
    content     = Column(Text, nullable=False)
    content_hash = Column(String, nullable=False, index=True)
    received_at = Column(DateTime(timezone=True), default=utc_now, index=True)
    processed   = Column(Boolean, default=False)
    campus_id = Column(String, nullable=True, index=True)
    site_id = Column(String, nullable=True, index=True)
    host_id = Column(String, nullable=True, index=True)
    collector_id = Column(String, nullable=True, index=True)
    os_type = Column(String, nullable=True, index=True)
    sequence = Column(Integer, nullable=True, index=True)
    checkpoint = Column(String, nullable=True)
    archive_id = Column(String, nullable=True, index=True)


class AuditEvent(Base):
    """
    Append-only audit trail with a hash chain for sensitive actions.
    """
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, index=True)
    actor = Column(String, nullable=False, index=True)
    actor_role = Column(String, nullable=False, index=True)
    action = Column(String, nullable=False, index=True)
    target = Column(String, nullable=True, index=True)
    outcome = Column(String, nullable=False, default="success")
    label = Column(String, nullable=False, default="normal", index=True)
    details = Column(Text, nullable=True)
    previous_hash = Column(String, nullable=True)
    event_hash = Column(String, nullable=False, unique=True, index=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, index=True)


class Command(Base):
    """
    Commands queued by the dashboard/engine for agents to execute.
    """
    __tablename__ = "commands"

    id          = Column(Integer, primary_key=True, index=True)
    agent_name  = Column(String, nullable=False, index=True)
    host        = Column(String, nullable=True)
    action      = Column(String, nullable=False)
    target      = Column(String, nullable=True)
    payload     = Column(Text, nullable=True)
    created_by  = Column(String, nullable=False, default="system")
    reason      = Column(Text, nullable=True)
    source      = Column(String, nullable=False, default="dashboard")
    status      = Column(String, default="pending", index=True)
    result      = Column(Text, nullable=True)
    created_at  = Column(DateTime(timezone=True), default=utc_now)
    updated_at  = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
    dispatched_at = Column(DateTime(timezone=True), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=True)
    correlation_id = Column(String, nullable=False, default=lambda: uuid.uuid4().hex)
    lock_token = Column(String, nullable=True)
    locked_at = Column(DateTime(timezone=True), nullable=True)


class User(Base):
    """
    Represents a dashboard user allowed to sign in.
    """
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, nullable=False, unique=True, index=True)
    email = Column(String, nullable=False, unique=True, index=True)
    role = Column(String, nullable=False)
    password_salt = Column(String, nullable=True)
    password_hash = Column(String, nullable=True)
    session_token = Column(String, nullable=True, unique=True, index=True)
    token_last_used = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    campus_scope = Column(String, nullable=True, index=True)
    site_scope = Column(String, nullable=True, index=True)
    auth_source = Column(String, nullable=True, default="local")

    __table_args__ = (
        UniqueConstraint("username", name="uq_users_username"),
        UniqueConstraint("email", name="uq_users_email"),
        UniqueConstraint("session_token", name="uq_users_session_token"),
    )


class LoginLockout(Base):
    """
    Tracks consecutive failed login attempts and temporary lockout state.
    """
    __tablename__ = "login_lockouts"

    id = Column(Integer, primary_key=True, index=True)
    identifier = Column(String, nullable=False, unique=True, index=True)
    failed_attempts = Column(Integer, nullable=False, default=0)
    lockout_level = Column(Integer, nullable=False, default=0)
    lockout_until = Column(DateTime(timezone=True), nullable=True, index=True)
    last_failed_at = Column(DateTime(timezone=True), nullable=True)
    last_success_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class Organization(Base):
    """
    Enterprise root scope for multi-campus deployments.
    """
    __tablename__ = "organizations"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(String, nullable=False, unique=True, index=True)
    name = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Campus(Base):
    """
    Logical campus or major regional business unit.
    """
    __tablename__ = "campuses"

    id = Column(Integer, primary_key=True, index=True)
    campus_id = Column(String, nullable=False, unique=True, index=True)
    org_id = Column(String, nullable=False, index=True)
    name = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Site(Base):
    """
    Physical or logical site within a campus.
    """
    __tablename__ = "sites"

    id = Column(Integer, primary_key=True, index=True)
    site_id = Column(String, nullable=False, unique=True, index=True)
    campus_id = Column(String, nullable=False, index=True)
    name = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class HostGroup(Base):
    """
    Grouping for managed endpoints inside a site.
    """
    __tablename__ = "host_groups"

    id = Column(Integer, primary_key=True, index=True)
    host_group_id = Column(String, nullable=False, unique=True, index=True)
    site_id = Column(String, nullable=False, index=True)
    name = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Collector(Base):
    """
    Campus collector responsible for local buffering and forwarding.
    """
    __tablename__ = "collectors"

    id = Column(Integer, primary_key=True, index=True)
    collector_id = Column(String, nullable=False, unique=True, index=True)
    name = Column(String, nullable=False)
    campus_id = Column(String, nullable=False, index=True)
    site_id = Column(String, nullable=True, index=True)
    token_hash = Column(String, nullable=True)
    status = Column(String, nullable=False, default="active")
    detect_only = Column(Boolean, default=True)
    source_health = Column(Text, nullable=True)
    capabilities = Column(Text, nullable=True)
    spool_depth = Column(Integer, default=0)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    last_batch_at = Column(DateTime(timezone=True), nullable=True)
    last_replay_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class HostAsset(Base):
    """
    Managed endpoint inventory record.
    """
    __tablename__ = "hosts"

    id = Column(Integer, primary_key=True, index=True)
    host_id = Column(String, nullable=False, unique=True, index=True)
    hostname = Column(String, nullable=False, index=True)
    os_type = Column(String, nullable=False, index=True)
    campus_id = Column(String, nullable=False, index=True)
    site_id = Column(String, nullable=True, index=True)
    host_group_id = Column(String, nullable=True, index=True)
    collector_id = Column(String, nullable=True, index=True)
    enrollment_state = Column(String, nullable=False, default="enrolled")
    last_seen = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class RawArchive(Base):
    """
    Compressed enterprise batch archive stored in PostgreSQL for hot retention.
    """
    __tablename__ = "raw_archives"

    id = Column(Integer, primary_key=True, index=True)
    archive_id = Column(String, nullable=False, unique=True, index=True)
    collector_id = Column(String, nullable=False, index=True)
    agent_name = Column(String, nullable=False, index=True)
    host_id = Column(String, nullable=True, index=True)
    campus_id = Column(String, nullable=True, index=True)
    site_id = Column(String, nullable=True, index=True)
    first_event_at = Column(String, nullable=True)
    last_event_at = Column(String, nullable=True)
    record_count = Column(Integer, nullable=False, default=0)
    compression = Column(String, nullable=False, default="gzip")
    checksum = Column(String, nullable=False, index=True)
    replay = Column(Boolean, default=False)
    payload = Column(LargeBinary, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, index=True)
