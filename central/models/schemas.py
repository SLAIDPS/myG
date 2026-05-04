from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


LogType = Literal["audit", "auth", "syslog", "web", "windows_event", "journal"]


class BaseLogRecord(BaseModel):
    log_type: LogType
    timestamp: str
    raw_message: str


class AuditLogRecord(BaseLogRecord):
    log_type: Literal["audit"] = "audit"
    processID: int | None = None
    threadID: int | None = None
    command: str | None = None
    userID: str | None = None
    hostName: str | None = None
    eventID: str | None = None
    eventName: str | None = None
    exitCode: int | None = None
    auid: str | None = None
    ses: str | None = None
    success: str | None = None


class AuthLogRecord(BaseLogRecord):
    log_type: Literal["auth"] = "auth"
    event: str | None = None
    user: str | None = None
    ip: str | None = None
    port: int | None = None
    status: str | None = None


class SyslogRecord(BaseLogRecord):
    log_type: Literal["syslog"] = "syslog"
    host: str | None = None
    process: str | None = None
    pid: int | None = None
    message: str | None = None
    event_type: str | None = None
    severity: str | None = None


class WebLogRecord(BaseLogRecord):
    log_type: Literal["web"] = "web"
    ip: str | None = None
    method: str | None = None
    url: str | None = None
    status: int | None = None
    userAgent: str | None = None
    referrer: str | None = None
    bytes: int | None = None


class WindowsEventRecord(BaseLogRecord):
    log_type: Literal["windows_event"] = "windows_event"


class JournalRecord(BaseLogRecord):
    log_type: Literal["journal"] = "journal"


LogRecord = (
    AuditLogRecord
    | AuthLogRecord
    | SyslogRecord
    | WebLogRecord
    | WindowsEventRecord
    | JournalRecord
)


class LogBatchIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    campus: str | None = None
    logs: list[LogRecord]


class HeartbeatIn(BaseModel):
    agent_id: str
    log_offsets: dict[str, int | str]
    timestamp: datetime
    uptime_seconds: int = Field(ge=0)


class DetectionResult(BaseModel):
    agent_id: str
    log_type: LogType
    timestamp: str
    detection_result: Literal["Normal", "Suspicious", "Attack"] | None = None
    detection_confidence: float | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    rule_matches: list[dict[str, Any]] = Field(default_factory=list)
    mse: float | None = None
    title: str | None = None
    description: str | None = None
    log_data: dict[str, Any]


class QueueStatus(BaseModel):
    rule_queue: int
    ml_queue: int
    db_queue: int


class AlertActionRequest(BaseModel):
    status: Literal["acknowledged", "escalated", "resolved", "false_positive"]
    notes: str | None = None


class StatsResponse(BaseModel):
    total_logs: int
    alerts_count: int
    attack_count: int
    blocked_ips_count: int
    active_agents: int
    detection_rate: float
    logs_by_type: dict[str, int]
    anomaly_rate: float
    suspicious_count: int


class BlockedIPCreateRequest(BaseModel):
    ip: str = Field(min_length=3, max_length=64)
    source: str = Field(default="manual", min_length=2, max_length=64)
    reason: str | None = Field(default=None, max_length=500)
    agent_id: str | None = Field(default=None, max_length=128)
    executor_url: str | None = None


class AgentRegisterRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    campus: str | None = Field(default=None, max_length=128)
    hostname: str | None = Field(default=None, max_length=255)
    role: str = Field(default="host_sensor", max_length=64)


class AgentActionRequest(BaseModel):
    reason: str | None = Field(default=None, max_length=500)


class ExportJobRequest(BaseModel):
    format: Literal["json", "csv"] = "json"
    filters: dict[str, Any] = Field(default_factory=dict)


class AIAnalyzeRequest(BaseModel):
    raw_log_id: str | None = None
    agent_id: str | None = None
    log: dict[str, Any] | None = None
