# ─────────────────────────────────────────────
#  SLAID — Pydantic Schemas (API I/O contracts)
# ─────────────────────────────────────────────

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class LogEntryOut(BaseModel):
    id: int
    time: str
    ip: str
    event: str
    score: float
    status: str
    created_at: datetime
    source_timestamp: Optional[str] = None
    protocol: Optional[str] = None
    dest_port: Optional[int] = None
    pkt_size: Optional[int] = None
    log_type: Optional[str] = None
    agent_name: Optional[str] = None
    source: Optional[str] = None
    host: Optional[str] = None
    reason: Optional[str] = None
    review_status: str
    feedback_label: Optional[str] = None
    reviewer_note: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    campus_id: Optional[str] = None
    site_id: Optional[str] = None
    host_id: Optional[str] = None
    collector_id: Optional[str] = None
    os_type: Optional[str] = None
    sequence: Optional[int] = None
    checkpoint: Optional[str] = None
    archive_id: Optional[str] = None

    model_config = {"from_attributes": True}


class BlockIPRequest(BaseModel):
    ip: str = Field(..., description="IPv4 address to block")
    agent_name: Optional[str] = Field(default=None, description="Target agent for the command")
    reason: Optional[str] = None
    duration_minutes: Optional[int] = Field(default=None, ge=1, le=10080, description="Optional temporary block duration in minutes")


class UnblockIPRequest(BaseModel):
    ip: str
    agent_name: Optional[str] = None
    reason: Optional[str] = None


class BlockIPResponse(BaseModel):
    success: bool
    message: str
    ip: str
    expires_at: Optional[datetime] = None


class BlockedIPOut(BaseModel):
    id: int
    ip: str
    reason: Optional[str] = None
    blocked_at: datetime
    active: bool
    agent_name: Optional[str] = None
    host: Optional[str] = None
    source: str
    block_type: str
    created_by: Optional[str] = None
    expires_at: Optional[datetime] = None
    released_at: Optional[datetime] = None
    release_reason: Optional[str] = None
    details: Optional[str] = None

    model_config = {"from_attributes": True}


class StatsOut(BaseModel):
    total_logs: int
    total_attacks: int
    open_alerts: int
    reviewed_alerts: int
    blocked_ips: int
    active_agents: int
    detection_rate: float
    logs_by_type: dict[str, int]
    heartbeat_events: int


class HealthOut(BaseModel):
    status: str
    simulator_enabled: bool
    engine_running: bool
    database_ready: bool


class AuthProvidersOut(BaseModel):
    local: bool
    oidc: bool
    oidc_start_path: Optional[str] = None


class AgentOut(BaseModel):
    id: int
    name: str
    role: str
    status: str
    last_seen: datetime
    events_proc: int
    host: Optional[str] = None
    last_error: Optional[str] = None
    last_heartbeat: Optional[datetime] = None
    started_at: Optional[datetime] = None
    last_ingest: Optional[datetime] = None
    last_command_poll: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    state_reason: Optional[str] = None
    heartbeat_age_seconds: Optional[int] = None
    ingest_lag_seconds: Optional[int] = None
    command_poll_age_seconds: Optional[int] = None
    campus_id: Optional[str] = None
    site_id: Optional[str] = None
    host_id: Optional[str] = None
    host_group_id: Optional[str] = None
    collector_id: Optional[str] = None
    os_type: Optional[str] = None
    agent_version: Optional[str] = None
    enrollment_state: Optional[str] = None
    source_health: Optional[str] = None
    last_checkpoint: Optional[str] = None
    capabilities: Optional[str] = None
    detect_only: Optional[bool] = None

    model_config = {"from_attributes": True}


class AgentRegisterRequest(BaseModel):
    name: str
    host: str
    role: str = "log_collector"
    token: str
    agent_secret: Optional[str] = Field(
        None,
        description="Agent-specific secret used for ongoing authentication. If omitted, the backend issues one and returns it.",
    )


class AgentRegisterResponse(BaseModel):
    success: bool
    agent_name: str
    host: str
    agent_secret: Optional[str] = None


class AgentRevokeResponse(BaseModel):
    success: bool
    agent_name: str
    status: str
    message: str


class AgentRevokeRequest(BaseModel):
    reason: Optional[str] = None


class AgentSecretRotateResponse(BaseModel):
    success: bool
    agent_name: str
    agent_secret: str
    message: str


class AuditEventOut(BaseModel):
    id: int
    actor: str
    actor_role: str
    action: str
    target: Optional[str] = None
    outcome: str
    label: str
    details: Optional[str] = None
    previous_hash: Optional[str] = None
    event_hash: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AgentHeartbeatRequest(BaseModel):
    token: str
    host: Optional[str] = None
    last_error: Optional[str] = None
    events_proc: int = 0


class AgentHeartbeatResponse(BaseModel):
    success: bool
    agent_name: str
    status: str


class IngestLogEvent(BaseModel):
    timestamp: Optional[str] = None
    log_type: str
    source: Optional[str] = None
    content: str
    content_hash: str
    ip: Optional[str] = None


class IngestLogsRequest(BaseModel):
    agent_name: str
    host: str
    token: str
    logs: list[IngestLogEvent]


class IngestLogsResponse(BaseModel):
    success: bool
    accepted: int
    alerts_created: int


class AlertReviewRequest(BaseModel):
    review_status: Literal["new", "acknowledged", "resolved", "false_positive"]
    feedback_label: Optional[Literal["confirmed_attack", "suspicious", "benign"]] = None
    reviewer_note: Optional[str] = None


class AlertReviewResponse(BaseModel):
    success: bool
    alert_id: int
    review_status: str
    feedback_label: Optional[str] = None


class RawLogOut(BaseModel):
    id: int
    agent_name: str
    host: str
    log_type: str
    source: Optional[str] = None
    source_timestamp: Optional[str] = None
    ip: Optional[str] = None
    content: str
    content_hash: str
    received_at: datetime
    processed: bool
    campus_id: Optional[str] = None
    site_id: Optional[str] = None
    host_id: Optional[str] = None
    collector_id: Optional[str] = None
    os_type: Optional[str] = None
    sequence: Optional[int] = None
    checkpoint: Optional[str] = None
    archive_id: Optional[str] = None

    model_config = {"from_attributes": True}


class CommandCreateRequest(BaseModel):
    agent_name: str
    action: Literal["block_ip", "unblock_ip", "kill_process"]
    target: Optional[str] = None
    payload: Optional[str] = None
    created_by: str = "dashboard"
    reason: Optional[str] = None
    source: str = "dashboard"
    duration_minutes: Optional[int] = Field(default=None, ge=1, le=10080, description="Optional temporary block duration in minutes")


class CommandOut(BaseModel):
    id: int
    agent_name: str
    host: Optional[str] = None
    action: str
    target: Optional[str] = None
    payload: Optional[str] = None
    created_by: str
    reason: Optional[str] = None
    source: str
    status: str
    result: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    dispatched_at: Optional[datetime] = None
    executed_at: Optional[datetime] = None
    correlation_id: Optional[str] = None
    lock_token: Optional[str] = None
    locked_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class CommandResultRequest(BaseModel):
    token: str
    command_id: int
    success: bool
    output: Optional[str] = None
    lock_token: Optional[str] = None


class CommandResultResponse(BaseModel):
    success: bool
    command_id: int
    status: str


class AlertExportOut(BaseModel):
    exported_at: datetime
    count: int
    alerts: list[LogEntryOut]


class LogExportOut(BaseModel):
    exported_at: datetime
    count: int
    logs: list[LogEntryOut]


class RawLogExportOut(BaseModel):
    exported_at: datetime
    count: int
    raw_logs: list[RawLogOut]


class CommandExportOut(BaseModel):
    exported_at: datetime
    count: int
    commands: list[CommandOut]


class BlockedIPExportOut(BaseModel):
    exported_at: datetime
    count: int
    blocked_ips: list[BlockedIPOut]


class AgentExportOut(BaseModel):
    exported_at: datetime
    count: int
    agents: list[AgentOut]


class LoginRequest(BaseModel):
    identifier: str = Field(..., description="Username or email address for authentication")
    password: str = Field(..., description="Account password")


class LoginResponse(BaseModel):
    username: str
    email: str
    role: str
    token: str
    message: Optional[str] = None


class LogoutResponse(BaseModel):
    success: bool
    message: str
