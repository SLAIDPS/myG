from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class EnterpriseSourceHealth(BaseModel):
    source_type: str
    status: str
    detail: Optional[str] = None
    checkpoint: Optional[str] = None


class EnterpriseAgentEnrollRequest(BaseModel):
    agent_id: str
    host_id: str
    hostname: str
    os_type: str = Field(..., pattern="^(linux|windows)$")
    organization_id: str = "default-org"
    campus_id: str
    site_id: Optional[str] = None
    host_group_id: Optional[str] = None
    collector_id: str
    agent_version: str = "1.0.0"
    enrollment_token: str
    agent_secret: Optional[str] = None
    capabilities: list[str] = Field(default_factory=list)
    source_health: list[EnterpriseSourceHealth] = Field(default_factory=list)


class EnterpriseAgentEnrollResponse(BaseModel):
    success: bool
    agent_id: str
    agent_secret: str
    detect_only: bool
    enrollment_state: str
    collector_id: str


class EnterpriseAgentHeartbeatRequest(BaseModel):
    token: str
    collector_id: Optional[str] = None
    events_proc: int = 0
    last_error: Optional[str] = None
    source_health: list[EnterpriseSourceHealth] = Field(default_factory=list)
    last_checkpoint: dict[str, dict] | str | None = None


class EnterpriseAgentHeartbeatResponse(BaseModel):
    success: bool
    agent_id: str
    status: str
    detect_only: bool


class CollectorEventIn(BaseModel):
    agent_id: str
    host_id: str
    os_type: str = Field(..., pattern="^(linux|windows)$")
    campus_id: str
    site_id: Optional[str] = None
    collector_id: str
    agent_version: str
    source_type: str
    sequence: int = Field(..., ge=0)
    checkpoint: Optional[str] = None
    event_time: Optional[str] = None
    ingest_time: Optional[str] = None
    raw_payload: str
    payload_sha256: str
    source_path: Optional[str] = None
    ip: Optional[str] = None


class CollectorBatchRequest(BaseModel):
    collector_token: str
    organization_id: str = "default-org"
    campus_id: str
    site_id: Optional[str] = None
    compression: str = "gzip"
    replay: bool = False
    first_event_time: Optional[str] = None
    last_event_time: Optional[str] = None
    source_health: list[EnterpriseSourceHealth] = Field(default_factory=list)
    events: list[CollectorEventIn]


class CollectorBatchResponse(BaseModel):
    success: bool
    collector_id: str
    accepted: int
    alerts_created: int
    archive_id: str
    spool_path: str


class EnterpriseEventOut(BaseModel):
    id: int
    agent_id: str
    host: Optional[str] = None
    host_id: Optional[str] = None
    campus_id: Optional[str] = None
    site_id: Optional[str] = None
    collector_id: Optional[str] = None
    os_type: Optional[str] = None
    log_type: Optional[str] = None
    source: Optional[str] = None
    source_timestamp: Optional[str] = None
    ip: str
    event: str
    status: str
    score: float
    reason: Optional[str] = None
    sequence: Optional[int] = None
    checkpoint: Optional[str] = None
    archive_id: Optional[str] = None
    created_at: datetime


class EnterpriseAlertOut(EnterpriseEventOut):
    review_status: str


class RawArchiveOut(BaseModel):
    archive_id: str
    collector_id: str
    agent_id: str
    host_id: Optional[str] = None
    campus_id: Optional[str] = None
    site_id: Optional[str] = None
    first_event_time: Optional[str] = None
    last_event_time: Optional[str] = None
    record_count: int
    compression: str
    checksum: str
    replay: bool
    payload_bytes: int
    created_at: datetime


class CollectorOut(BaseModel):
    collector_id: str
    campus_id: str
    site_id: Optional[str] = None
    status: str
    detect_only: bool
    spool_depth: int
    last_seen: Optional[datetime] = None
    last_batch_at: Optional[datetime] = None
    source_health: Optional[str] = None
    capabilities: Optional[str] = None


class EnterpriseSearchResponse(BaseModel):
    count: int
    results: list[EnterpriseEventOut]


class EnterpriseAlertResponse(BaseModel):
    count: int
    alerts: list[EnterpriseAlertOut]


class RawArchiveResponse(BaseModel):
    count: int
    archives: list[RawArchiveOut]
