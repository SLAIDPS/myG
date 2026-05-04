# ─────────────────────────────────────────────
#  SLAID — API Routes
# ─────────────────────────────────────────────

import base64
import ipaddress
import math
import json
import logging
import re
import uuid
from functools import lru_cache
from datetime import UTC, timedelta
from urllib.parse import urlencode
from urllib.error import HTTPError as UrlHTTPError, URLError
from urllib.request import Request, urlopen
from typing import List

from fastapi import APIRouter, Depends, Header, HTTPException, Response, Cookie, Query
from fastapi.responses import RedirectResponse, StreamingResponse
from sqlalchemy import func, or_, text
from sqlalchemy.orm import Session

from api.schemas import (
    AgentExportOut,
    AgentOut,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentRegisterRequest,
    AgentRegisterResponse,
    AlertExportOut,
    BlockedIPExportOut,
    AuthProvidersOut,
    CommandExportOut,
    LogExportOut,
    AlertReviewRequest,
    AlertReviewResponse,
    BlockedIPOut,
    BlockIPRequest,
    BlockIPResponse,
    AgentRevokeRequest,
    AgentRevokeResponse,
    AgentSecretRotateResponse,
    AuditEventOut,
    CommandCreateRequest,
    CommandOut,
    CommandResultRequest,
    CommandResultResponse,
    HealthOut,
    IngestLogsRequest,
    IngestLogsResponse,
    LogEntryOut,
    RawLogExportOut,
    RawLogOut,
    StatsOut,
    UnblockIPRequest,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
)
from config import (
    AGENT_SHARED_TOKEN,
    AGENT_OFFLINE_SECONDS,
    AGENT_STALE_SECONDS,
    AUTO_ENROLL_UNKNOWN_AGENTS,
    ENABLE_SIMULATOR,
    FRONTEND_URL,
    OIDC_ADMIN_GROUPS,
    OIDC_CLIENT_ID,
    OIDC_CLIENT_SECRET,
    OIDC_DEFAULT_ROLE,
    OIDC_ENABLED,
    OIDC_ISSUER,
    OIDC_REDIRECT_URI,
    OIDC_SCOPES,
    OIDC_SECURITY_GROUPS,
    OIDC_STATE_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE,
    SESSION_IDLE_TIMEOUT_MINUTES,
)
from database.db import get_db
from database.models import AgentStatus, AuditEvent, BlockedIP, Command, LogEntry, LoginLockout, RawLog, User
from engine.central_engine import engine as central_engine
from utils.live_events import publish_dashboard_refresh, stream_events
from utils.security import (
    build_audit_hash,
    generate_secret_token,
    hash_token,
    serialise_audit_details,
    verify_password,
)
from utils.time import utc_now

log = logging.getLogger("slaid.api")
router = APIRouter()
ALLOWED_COMMAND_ACTIONS = {"block_ip", "unblock_ip", "kill_process"}
PROCESS_TARGET_RE = re.compile(r"^[A-Za-z0-9._:@/+\\-]{1,120}$")
READ_ROLES = {"admin", "security"}
SECURITY_ROLES = {"security"}
ADMIN_ONLY_ROLES = {"admin"}
SYSTEM_AGENT_ROLES = {"traffic_monitor", "anomaly_detector", "signature_detector", "orchestrator"}
LOGIN_FAILURE_LIMIT = 5
LOGIN_INITIAL_LOCKOUT_MINUTES = 5
SECRET_COOKIE_MAX_AGE = SESSION_IDLE_TIMEOUT_MINUTES * 60
OIDC_STATE_COOKIE_MAX_AGE = 300


def _token_hash(token: str) -> str:
    return hash_token(token)


def _clean_optional_secret(secret: str | None) -> str | None:
    if secret is None:
        return None
    secret = secret.strip()
    return secret or None


def _normalise_login_identifier(identifier: str | None) -> str:
    return re.sub(r"\s+", " ", (identifier or "").strip()).lower()


def _login_lockout_key(user: User | None, identifier: str | None) -> str:
    if user is not None:
        return f"user:{user.id}"
    normalized = _normalise_login_identifier(identifier)
    return f"identifier:{normalized or 'unknown'}"


def _get_login_lockout(db: Session, identifier: str) -> LoginLockout:
    state = db.query(LoginLockout).filter(LoginLockout.identifier == identifier).first()
    if state:
        return state
    state = LoginLockout(identifier=identifier)
    db.add(state)
    db.flush()
    return state


def _lockout_minutes(lockout_level: int) -> int:
    level = max(1, lockout_level)
    return LOGIN_INITIAL_LOCKOUT_MINUTES * (2 ** (level - 1))


def _utc_datetime(value):
    if not value:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _format_lockout_message(retry_after_seconds: int) -> str:
    retry_after_minutes = max(1, math.ceil(retry_after_seconds / 60))
    minute_label = "minute" if retry_after_minutes == 1 else "minutes"
    return f"Too many failed login attempts. Please try again in {retry_after_minutes} {minute_label}."


def _require_user(
    current_user: User | None,
    db: Session | None = None,
    *,
    action: str | None = None,
    target: str | None = None,
) -> User:
    if not isinstance(current_user, User):
        if db is not None and action:
            _commit_audit_event(
                db,
                actor="anonymous",
                actor_role="anonymous",
                action=action,
                target=target,
                outcome="denied",
                label="suspicious",
                details={"reason": "missing_auth_context"},
            )
        raise HTTPException(status_code=401, detail="Missing auth context")
    return current_user


def _require_role(
    current_user: User | None,
    allowed_roles: set[str],
    db: Session | None = None,
    *,
    action: str | None = None,
    target: str | None = None,
) -> User:
    user = _require_user(current_user, db=db, action=action, target=target)
    if user.role not in allowed_roles:
        if db is not None and action:
            _commit_audit_event(
                db,
                actor=user.username,
                actor_role=user.role,
                action=action,
                target=target,
                outcome="denied",
                label="suspicious",
                details={
                    "reason": "insufficient_role",
                    "required_roles": sorted(allowed_roles),
                    "actual_role": user.role,
                },
            )
        raise HTTPException(status_code=403, detail="Insufficient role")
    return user


def _normalise_ipv4(target: str) -> str:
    try:
        return str(ipaddress.IPv4Address(target))
    except ipaddress.AddressValueError as exc:
        raise HTTPException(status_code=400, detail="A valid IPv4 target is required") from exc


def _get_agent(db: Session, agent_name: str) -> AgentStatus:
    agent = db.query(AgentStatus).filter(AgentStatus.name == agent_name).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Unknown agent")
    return agent


def _bootstrap_agent(db: Session, agent_name: str, token: str, *, host: str | None = None) -> AgentStatus:
    now = utc_now()
    agent = AgentStatus(
        name=agent_name,
        role="log_collector",
        status="active",
        last_seen=now,
        started_at=now,
        host=host,
        token_hash=_token_hash(token),
    )
    db.add(agent)
    _append_audit_event(
        db,
        actor=agent_name,
        actor_role="log_collector",
        action="agent_bootstrap",
        target=agent_name,
        label="normal",
        details={"reason": "auto_enrolled_unknown_agent", "host": host},
    )
    return agent


def _queue_command(
    db: Session,
    *,
    agent: AgentStatus,
    action: str,
    target: str | None,
    payload: str | None,
    created_by: str,
    reason: str | None,
    source: str,
) -> Command:
    command = Command(
        agent_name=agent.name,
        host=agent.host,
        action=action,
        target=target,
        payload=payload,
        created_by=created_by,
        reason=reason,
        source=source,
        correlation_id=str(uuid.uuid4()),
    )
    db.add(command)
    return command


def _blocked_ip_details(
    *,
    ip: str,
    reason: str | None,
    agent_name: str | None,
    host: str | None,
    source: str,
    block_type: str,
    created_by: str | None,
    duration_minutes: int | None = None,
    expires_at=None,
    release_reason: str | None = None,
) -> str:
    payload = {
        "ip": ip,
        "reason": reason,
        "agent_name": agent_name,
        "host": host,
        "source": source,
        "block_type": block_type,
        "created_by": created_by,
        "duration_minutes": duration_minutes,
        "expires_at": expires_at.isoformat() if expires_at else None,
        "release_reason": release_reason,
    }
    return json.dumps({key: value for key, value in payload.items() if value is not None}, sort_keys=True, separators=(",", ":"))


def _latest_audit_hash(db: Session) -> str | None:
    latest = db.query(AuditEvent).order_by(AuditEvent.id.desc()).first()
    return latest.event_hash if latest else None


def _append_audit_event(
    db: Session,
    *,
    actor: str,
    actor_role: str,
    action: str,
    target: str | None = None,
    outcome: str = "success",
    label: str = "normal",
    details: dict | None = None,
) -> AuditEvent:
    payload = {
        "actor": actor,
        "actor_role": actor_role,
        "action": action,
        "target": target,
        "outcome": outcome,
        "label": label,
        "details": details or {},
        "created_at": utc_now().isoformat(),
    }
    previous_hash = _latest_audit_hash(db)
    event_hash = build_audit_hash(previous_hash, payload)
    event = AuditEvent(
        actor=actor,
        actor_role=actor_role,
        action=action,
        target=target,
        outcome=outcome,
        label=label,
        details=serialise_audit_details(details),
        previous_hash=previous_hash,
        event_hash=event_hash,
    )
    db.add(event)
    return event


def _process_expired_blocks(db: Session) -> None:
    """Expire temporary blocks and queue unblock commands when needed."""
    expired = (
        db.query(BlockedIP)
        .filter(BlockedIP.active == True, BlockedIP.expires_at != None, BlockedIP.expires_at <= utc_now())
        .all()
    )
    for entry in expired:
        entry.active = False
        entry.released_at = utc_now()
        entry.release_reason = entry.release_reason or "expired"
        # queue an unblock command for the agent that applied the block
        if entry.agent_name:
            agent = db.query(AgentStatus).filter(AgentStatus.name == entry.agent_name).first()
            if agent:
                cmd = Command(
                    agent_name=agent.name,
                    host=agent.host,
                    action="unblock_ip",
                    target=entry.ip,
                    payload=f"iptables -D INPUT -s {entry.ip} -j DROP",
                    created_by="system",
                    reason="Auto-unblock scheduled",
                    source="engine",
                    correlation_id=str(uuid.uuid4()),
                )
                db.add(cmd)
        _append_audit_event(
            db,
            actor=entry.created_by or "system",
            actor_role="system",
            action="block_expired",
            target=entry.ip,
            label="normal",
            details={
                "ip": entry.ip,
                "expires_at": entry.expires_at.isoformat() if entry.expires_at else None,
                "agent_name": entry.agent_name,
                "host": entry.host,
                "source": entry.source,
                "block_type": entry.block_type,
                "release_reason": entry.release_reason,
            },
        )
    if expired:
        db.commit()


def _commit_audit_event(
    db: Session,
    *,
    actor: str,
    actor_role: str,
    action: str,
    target: str | None = None,
    outcome: str = "success",
    label: str = "normal",
    details: dict | None = None,
) -> AuditEvent:
    event = _append_audit_event(
        db,
        actor=actor,
        actor_role=actor_role,
        action=action,
        target=target,
        outcome=outcome,
        label=label,
        details=details,
    )
    db.commit()
    return event


def _verify_agent(agent_name: str, token: str, db: Session) -> AgentStatus:
    try:
        agent = _get_agent(db, agent_name)
    except HTTPException as exc:
        if exc.status_code == 404:
            if AUTO_ENROLL_UNKNOWN_AGENTS:
                return _bootstrap_agent(db, agent_name, token)
            _commit_audit_event(
                db,
                actor=agent_name,
                actor_role="agent",
                action="agent_auth",
                target=agent_name,
                outcome="failed",
                label="suspicious",
                details={"reason": "unknown_agent"},
            )
        raise

    if agent.revoked_at:
        _commit_audit_event(
            db,
            actor=agent.name,
            actor_role=agent.role,
            action="agent_auth",
            target=agent.name,
            outcome="denied",
            label="suspicious",
            details={"reason": "credentials_revoked"},
        )
        raise HTTPException(status_code=403, detail="Agent credentials revoked")

    supplied_hash = _token_hash(token)
    if agent.token_hash and agent.token_hash == supplied_hash:
        return agent

    if not agent.token_hash and token == AGENT_SHARED_TOKEN:
        return agent

    _commit_audit_event(
        db,
        actor=agent.name,
        actor_role=agent.role,
        action="agent_auth",
        target=agent.name,
        outcome="failed",
        label="suspicious",
        details={"reason": "invalid_agent_token"},
    )
    raise HTTPException(status_code=401, detail="Invalid agent token")


def _validate_command(action: str, target: str | None) -> None:
    if action not in ALLOWED_COMMAND_ACTIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported action: {action}")

    if action in {"block_ip", "unblock_ip"}:
        if not target:
            raise HTTPException(status_code=400, detail="A valid IPv4 target is required")
        _normalise_ipv4(target)

    if action == "kill_process":
        if not target or not PROCESS_TARGET_RE.match(target):
            raise HTTPException(status_code=400, detail="A safe process target is required")


def _agent_age_seconds(value) -> int | None:
    if not value:
        return None
    age_seconds = int(max(0, (utc_now() - _utc_datetime(value)).total_seconds()))
    return age_seconds


def _agent_display_status(agent: AgentStatus) -> str:
    if agent.revoked_at:
        return "revoked"
    if agent.status == "error" or (agent.last_error and str(agent.last_error).strip()):
        return "error"
    age_seconds = _agent_age_seconds(agent.last_seen)
    if age_seconds is None:
        return "offline"
    if age_seconds <= AGENT_STALE_SECONDS:
        return "active"
    if age_seconds <= AGENT_OFFLINE_SECONDS:
        return "stale"
    return "offline"


def _agent_state_reason(agent: AgentStatus, display_status: str, age_seconds: int | None) -> str:
    if display_status == "revoked":
        return agent.last_error or "Enrollment revoked"
    if display_status == "error":
        return agent.last_error or "Agent reported an error"
    if display_status == "active":
        if age_seconds is None:
            return "Heartbeat received recently"
        return f"Heartbeat {age_seconds}s ago"
    if display_status == "stale":
        if age_seconds is None:
            return "Heartbeat overdue"
        return f"No heartbeat for {age_seconds}s"
    if age_seconds is None:
        return "No heartbeat recorded yet"
    return f"Offline for {age_seconds}s"


def _agent_out(agent: AgentStatus) -> AgentOut:
    display_status = _agent_display_status(agent)
    last_seen_age = _agent_age_seconds(agent.last_seen)
    return AgentOut(
        id=agent.id,
        name=agent.name,
        role=agent.role,
        status=display_status,
        last_seen=agent.last_seen,
        events_proc=agent.events_proc or 0,
        host=agent.host,
        last_error=agent.last_error,
        last_heartbeat=agent.last_heartbeat,
        started_at=agent.started_at,
        last_ingest=agent.last_ingest,
        last_command_poll=agent.last_command_poll,
        revoked_at=agent.revoked_at,
        state_reason=_agent_state_reason(agent, display_status, last_seen_age),
        heartbeat_age_seconds=_agent_age_seconds(agent.last_heartbeat),
        ingest_lag_seconds=_agent_age_seconds(agent.last_ingest),
        command_poll_age_seconds=_agent_age_seconds(agent.last_command_poll),
        campus_id=agent.campus_id,
        site_id=agent.site_id,
        host_id=agent.host_id,
        host_group_id=agent.host_group_id,
        collector_id=agent.collector_id,
        os_type=agent.os_type,
        agent_version=agent.agent_version,
        enrollment_state=agent.enrollment_state,
        source_health=agent.source_health,
        last_checkpoint=agent.last_checkpoint,
        capabilities=agent.capabilities,
        detect_only=agent.detect_only,
    )


def _parse_bearer_token(header: str | None) -> str | None:
    if not isinstance(header, str) or not header:
        return None
    parts = header.split()
    if len(parts) != 2:
        return None
    scheme, token = parts
    if scheme.lower() != "bearer":
        return None
    return token.strip()


def _parse_session_token(authorization: str | None, session_cookie: str | None) -> str | None:
    token = _parse_bearer_token(authorization)
    if token:
        return token
    if session_cookie:
        return session_cookie.strip()
    return None


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite=SESSION_COOKIE_SAMESITE,
        max_age=SECRET_COOKIE_MAX_AGE,
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")


def _set_oidc_state_cookie(response: Response, state: str, nonce: str) -> None:
    payload = json.dumps({"state": state, "nonce": nonce}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    encoded_payload = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    response.set_cookie(
        key=OIDC_STATE_COOKIE_NAME,
        value=encoded_payload,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite=SESSION_COOKIE_SAMESITE,
        max_age=OIDC_STATE_COOKIE_MAX_AGE,
        path="/",
    )


def _clear_oidc_state_cookie(response: Response) -> None:
    response.delete_cookie(OIDC_STATE_COOKIE_NAME, path="/")


def _is_oidc_configured() -> bool:
    return bool(OIDC_ENABLED and OIDC_ISSUER and OIDC_CLIENT_ID and OIDC_REDIRECT_URI)


@lru_cache(maxsize=1)
def _load_oidc_metadata() -> dict[str, str]:
    if not _is_oidc_configured():
        raise HTTPException(status_code=400, detail="OIDC is not configured")

    discovery_url = f"{OIDC_ISSUER.rstrip('/')}/.well-known/openid-configuration"
    try:
        request = Request(discovery_url, headers={"Accept": "application/json"})
        with urlopen(request, timeout=10.0) as response:
            metadata = json.load(response)
    except (UrlHTTPError, URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=502, detail="Unable to load OIDC metadata") from exc

    authorization_endpoint = metadata.get("authorization_endpoint")
    token_endpoint = metadata.get("token_endpoint")
    userinfo_endpoint = metadata.get("userinfo_endpoint")
    if not authorization_endpoint or not token_endpoint:
        raise HTTPException(status_code=502, detail="OIDC provider metadata is incomplete")

    return {
        "authorization_endpoint": authorization_endpoint,
        "token_endpoint": token_endpoint,
        "userinfo_endpoint": userinfo_endpoint or "",
    }


def _decode_oidc_token_claims(raw_token: str | None) -> dict:
    if not raw_token:
        return {}
    parts = raw_token.split(".")
    if len(parts) < 2:
        return {}
    payload = parts[1]
    padding = "=" * (-len(payload) % 4)
    try:
        decoded = base64.urlsafe_b64decode(f"{payload}{padding}")
        claims = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _decode_oidc_state_cookie(raw_cookie: str | None) -> dict:
    if not isinstance(raw_cookie, str) or not raw_cookie:
        return {}
    padding = "=" * (-len(raw_cookie) % 4)
    try:
        decoded = base64.urlsafe_b64decode(f"{raw_cookie}{padding}")
        payload = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _flatten_claim_values(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        values: list[str] = []
        for nested in value.values():
            values.extend(_flatten_claim_values(nested))
        return values
    if isinstance(value, (list, tuple, set)):
        values: list[str] = []
        for nested in value:
            values.extend(_flatten_claim_values(nested))
        return values
    return [str(value)]


def _extract_oidc_groups(claims: dict) -> set[str]:
    groups: set[str] = set()
    for key in ("groups", "roles", "role", "memberOf", "realm_access"):
        groups.update(item.strip().lower() for item in _flatten_claim_values(claims.get(key)) if item.strip())
    return groups


def _build_unique_username(db: Session, base: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base or "oidc-user").strip("-").lower() or "oidc-user"
    candidate = slug
    index = 2
    while db.query(User).filter(User.username == candidate).first():
        candidate = f"{slug}-{index}"
        index += 1
    return candidate


def _resolve_oidc_role(claims: dict, existing_user: User | None = None) -> str:
    if existing_user:
        return existing_user.role
    groups = _extract_oidc_groups(claims)
    if groups & OIDC_ADMIN_GROUPS:
        return "admin"
    if groups & OIDC_SECURITY_GROUPS:
        return "security"
    return OIDC_DEFAULT_ROLE


def _upsert_oidc_user(db: Session, claims: dict) -> User:
    identity = str(
        claims.get("email")
        or claims.get("preferred_username")
        or claims.get("upn")
        or claims.get("sub")
        or ""
    ).strip()
    if not identity:
        raise HTTPException(status_code=401, detail="OIDC provider did not return a usable identity")

    email = identity if "@" in identity else f"{identity}@oidc.local"
    username_candidates = [
        claims.get("preferred_username"),
        claims.get("nickname"),
        email.split("@", 1)[0],
        identity.split("@", 1)[0],
    ]
    existing = None
    for candidate in username_candidates:
        if not candidate:
            continue
        existing = db.query(User).filter(or_(User.email == email, User.username == str(candidate))).first()
        if existing:
            break

    if existing:
        return existing

    username_seed = str(claims.get("preferred_username") or claims.get("nickname") or email.split("@", 1)[0])
    user = User(
        username=_build_unique_username(db, username_seed),
        email=email,
        role=_resolve_oidc_role(claims),
    )
    db.add(user)
    return user


def _issue_user_session(user: User, db: Session) -> str:
    token = generate_secret_token()
    user.session_token = token
    user.token_last_used = utc_now()
    user.last_login_at = utc_now()
    db.commit()
    db.refresh(user)
    return token


def get_current_user(
    authorization: str | None = Header(None),
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
    db: Session = Depends(get_db),
) -> User:
    token = _parse_session_token(authorization, session_cookie)
    if not token:
        raise HTTPException(status_code=401, detail="Missing auth token")
    user = db.query(User).filter(User.session_token == token).first()
    if not user:
        _commit_audit_event(
            db,
            actor="anonymous",
            actor_role="anonymous",
            action="session_auth",
            target="dashboard",
            outcome="failed",
            label="suspicious",
            details={"reason": "invalid_auth_token"},
        )
        raise HTTPException(status_code=401, detail="Invalid auth token")
    if user.token_last_used:
        last_used = user.token_last_used if user.token_last_used.tzinfo else user.token_last_used.replace(tzinfo=UTC)
        if utc_now() - last_used > timedelta(minutes=SESSION_IDLE_TIMEOUT_MINUTES):
            user.session_token = None
            user.token_last_used = None
            db.commit()
            _commit_audit_event(
                db,
                actor=user.username,
                actor_role=user.role,
                action="session_auth",
                target="dashboard",
                outcome="denied",
                label="suspicious",
                details={"reason": "session_expired"},
            )
            raise HTTPException(status_code=401, detail="Session expired")
    user.token_last_used = utc_now()
    db.commit()
    db.refresh(user)
    return user


@router.post("/agents/register", response_model=AgentRegisterResponse, tags=["Agents"])
def register_agent(req: AgentRegisterRequest, db: Session = Depends(get_db)):
    if req.token != AGENT_SHARED_TOKEN:
        _commit_audit_event(
            db,
            actor=req.name,
            actor_role=req.role,
            action="agent_enroll",
            target=req.host,
            outcome="failed",
            label="suspicious",
            details={"reason": "invalid_master_token", "agent_name": req.name, "host": req.host},
        )
        raise HTTPException(status_code=401, detail="Invalid agent token")

    agent = db.query(AgentStatus).filter(AgentStatus.name == req.name).first()
    secret = _clean_optional_secret(req.agent_secret) or generate_secret_token()
    if agent:
        previous_hash = agent.token_hash
        if agent.revoked_at:
            _commit_audit_event(
                db,
                actor=req.name,
                actor_role=req.role,
                action="agent_enroll",
                target=req.host,
                outcome="denied",
                label="suspicious",
                details={"reason": "agent_enrollment_revoked", "agent_name": req.name, "host": req.host},
            )
            raise HTTPException(status_code=403, detail="Agent enrollment revoked")
        agent.status = "active"
        agent.host = req.host
        agent.role = req.role
        agent.last_seen = utc_now()
        agent.started_at = agent.started_at or utc_now()
        agent.token_hash = _token_hash(secret)
        if previous_hash != agent.token_hash:
            agent.secret_rotated_at = utc_now()
        agent.last_error = None
    else:
        db.add(
            AgentStatus(
                name=req.name,
                host=req.host,
                role=req.role,
                status="active",
                token_hash=_token_hash(secret),
                started_at=utc_now(),
            )
        )
    db.commit()
    _append_audit_event(
        db,
        actor=req.name,
        actor_role=req.role,
        action="agent_enroll",
        target=req.host,
        label="normal",
        details={"agent_name": req.name, "host": req.host},
    )
    db.commit()
    publish_dashboard_refresh("agents", agent_name=req.name, action="register")
    log.info("👤 Registered agent %s on %s", req.name, req.host)
    return AgentRegisterResponse(success=True, agent_name=req.name, host=req.host, agent_secret=secret)


@router.get("/agents", response_model=List[AgentOut], tags=["Agents"])
def get_agents(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, READ_ROLES, db=db, action="agent_list", target="agents")
    agents = db.query(AgentStatus).order_by(AgentStatus.name.asc()).all()
    return [_agent_out(agent) for agent in agents]


@router.get("/agents/export", response_model=AgentExportOut, tags=["Agents"])
def export_agents(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="agent_export", target="agents")
    agents = db.query(AgentStatus).order_by(AgentStatus.name.asc()).all()
    return AgentExportOut(exported_at=utc_now(), count=len(agents), agents=[_agent_out(agent) for agent in agents])


@router.post("/agents/{agent_name}/revoke", response_model=AgentRevokeResponse, tags=["Agents"])
def revoke_agent(
    agent_name: str,
    req: AgentRevokeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    admin = _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="agent_revoke", target=agent_name)
    agent = _get_agent(db, agent_name)
    agent.revoked_at = utc_now()
    agent.status = "revoked"
    agent.token_hash = None
    agent.last_error = req.reason or "Revoked by admin"
    db.commit()
    _append_audit_event(
        db,
        actor=admin.username,
        actor_role=admin.role,
        action="agent_revoke",
        target=agent.name,
        label="normal",
        details={"reason": req.reason or "Revoked by admin"},
    )
    db.commit()
    publish_dashboard_refresh("agents", agent_name=agent.name, action="revoke")
    return AgentRevokeResponse(
        success=True,
        agent_name=agent.name,
        status=agent.status,
        message="Agent revoked",
    )


@router.post("/agents/{agent_name}/rotate-secret", response_model=AgentSecretRotateResponse, tags=["Agents"])
def rotate_agent_secret(
    agent_name: str,
    req: AgentRevokeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    admin = _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="agent_rotate_secret", target=agent_name)
    agent = _get_agent(db, agent_name)
    new_secret = generate_secret_token()
    agent.token_hash = _token_hash(new_secret)
    agent.revoked_at = None
    agent.secret_rotated_at = utc_now()
    agent.status = "active"
    agent.last_error = None
    db.commit()
    _append_audit_event(
        db,
        actor=admin.username,
        actor_role=admin.role,
        action="agent_rotate_secret",
        target=agent.name,
        label="normal",
        details={"reason": req.reason or "Secret rotated"},
    )
    db.commit()
    publish_dashboard_refresh("agents", agent_name=agent.name, action="rotate_secret")
    return AgentSecretRotateResponse(
        success=True,
        agent_name=agent.name,
        agent_secret=new_secret,
        message="Agent secret rotated",
    )


@router.post("/agents/{agent_name}/heartbeat", response_model=AgentHeartbeatResponse, tags=["Agents"])
def heartbeat_agent(agent_name: str, req: AgentHeartbeatRequest, db: Session = Depends(get_db)):
    agent = _verify_agent(agent_name, req.token, db)
    agent.last_seen = utc_now()
    agent.last_heartbeat = utc_now()
    agent.heartbeat_count = (agent.heartbeat_count or 0) + 1
    agent.started_at = agent.started_at or agent.last_seen
    if req.host:
        agent.host = req.host
    if req.events_proc:
        agent.events_proc = req.events_proc
    agent.last_error = req.last_error
    agent.status = "error" if req.last_error else "active"
    db.commit()
    if req.last_error:
        log.warning("⚠️  Heartbeat error from %s: %s", agent_name, req.last_error)
    publish_dashboard_refresh("agents", agent_name=agent_name, action="heartbeat")
    return AgentHeartbeatResponse(success=True, agent_name=agent_name, status=agent.status)


@router.post("/ingest", response_model=IngestLogsResponse, tags=["Ingestion"])
def ingest_logs(req: IngestLogsRequest, db: Session = Depends(get_db)):
    agent = _verify_agent(req.agent_name, req.token, db)
    agent.last_seen = utc_now()
    agent.host = req.host
    agent.status = "error" if agent.last_error else "active"
    agent.events_proc += len(req.logs)
    agent.last_ingest = utc_now()
    agent.started_at = agent.started_at or agent.last_seen
    db.commit()

    accepted, alerts_created = central_engine.ingest_logs(
        [item.model_dump() for item in req.logs],
        req.agent_name,
        req.host,
    )
    return IngestLogsResponse(success=True, accepted=accepted, alerts_created=alerts_created)


@router.get("/logs", response_model=List[LogEntryOut], tags=["Logs"])
def get_logs(limit: int = 200, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, SECURITY_ROLES, db=db, action="log_read", target="logs")
    entries = db.query(LogEntry).order_by(LogEntry.id.desc()).limit(limit).all()
    return list(reversed(entries))


@router.get("/logs/export", response_model=LogExportOut, tags=["Logs"])
def export_logs(status: str | None = None, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, SECURITY_ROLES, db=db, action="log_export", target=status or "logs")
    query = db.query(LogEntry).order_by(LogEntry.id.asc())
    if status == "attack":
        query = query.filter(LogEntry.status == "Attack")
    elif status == "normal":
        query = query.filter(LogEntry.status != "Attack")
    logs = query.limit(1000).all()
    return LogExportOut(exported_at=utc_now(), count=len(logs), logs=logs)


@router.get("/alerts", response_model=List[LogEntryOut], tags=["Logs"])
def get_alerts(limit: int = 100, review_status: str | None = None, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, SECURITY_ROLES, db=db, action="alert_read", target=review_status or "alerts")
    query = (
        db.query(LogEntry)
        .filter(LogEntry.status == "Attack")
        .order_by(LogEntry.id.desc())
    )
    if review_status:
        query = query.filter(LogEntry.review_status == review_status)
    entries = query.limit(limit).all()
    return list(reversed(entries))


@router.get("/alerts/export", response_model=AlertExportOut, tags=["Logs"])
def export_alerts(review_status: str | None = None, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, SECURITY_ROLES, db=db, action="alert_export", target=review_status or "alerts")
    query = db.query(LogEntry).filter(LogEntry.status == "Attack").order_by(LogEntry.id.asc())
    if review_status:
        query = query.filter(LogEntry.review_status == review_status)
    alerts = query.limit(1000).all()
    return AlertExportOut(exported_at=utc_now(), count=len(alerts), alerts=alerts)


@router.patch("/alerts/{alert_id}/review", response_model=AlertReviewResponse, tags=["Logs"])
def review_alert(alert_id: int, req: AlertReviewRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    user = _require_role(current_user, SECURITY_ROLES, db=db, action="alert_review", target=str(alert_id))
    alert = db.query(LogEntry).filter(LogEntry.id == alert_id, LogEntry.status == "Attack").first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.review_status = req.review_status
    alert.feedback_label = req.feedback_label
    alert.reviewer_note = req.reviewer_note
    alert.reviewed_at = utc_now()
    db.commit()
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="alert_review",
        target=str(alert.id),
        label="normal",
        details={
            "review_status": req.review_status,
            "feedback_label": req.feedback_label,
        },
    )
    db.commit()
    publish_dashboard_refresh("alerts", alert_id=alert.id, action="review")
    return AlertReviewResponse(
        success=True,
        alert_id=alert.id,
        review_status=alert.review_status,
        feedback_label=alert.feedback_label,
    )


@router.get("/raw-logs", response_model=List[RawLogOut], tags=["Logs"])
def get_raw_logs(limit: int = 100, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="raw_log_read", target="raw-logs")
    return db.query(RawLog).order_by(RawLog.id.desc()).limit(limit).all()


@router.get("/raw-logs/export", response_model=RawLogExportOut, tags=["Logs"])
def export_raw_logs(log_type: str | None = None, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="raw_log_export", target=log_type or "raw-logs")
    query = db.query(RawLog).order_by(RawLog.id.asc())
    if log_type:
        query = query.filter(RawLog.log_type == log_type)
    raw_logs = query.limit(1000).all()
    return RawLogExportOut(exported_at=utc_now(), count=len(raw_logs), raw_logs=raw_logs)


@router.post("/block", response_model=BlockIPResponse, tags=["Blocking"])
def block_ip(req: BlockIPRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    user = _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="block_ip", target=req.ip)
    _process_expired_blocks(db)
    ip = _normalise_ipv4(req.ip)
    agent = _get_agent(db, req.agent_name) if req.agent_name else None

    existing = db.query(BlockedIP).filter(BlockedIP.ip == ip).first()
    expires_at = None
    if req.duration_minutes:
        expires_at = utc_now() + timedelta(minutes=int(req.duration_minutes))
    details = _blocked_ip_details(
        ip=ip,
        reason=req.reason or "Manual block via dashboard",
        agent_name=req.agent_name,
        host=agent.host if agent else (existing.host if existing else None),
        source="dashboard",
        block_type="manual",
        created_by=user.username,
        duration_minutes=req.duration_minutes,
        expires_at=expires_at,
    )

    if existing:
        was_active = bool(existing.active)
        queued_command = False
        existing.active = True
        existing.blocked_at = utc_now()
        existing.released_at = None
        existing.release_reason = None
        existing.created_by = user.username
        existing.reason = req.reason or existing.reason or "Manual block via dashboard"
        existing.agent_name = req.agent_name or existing.agent_name
        existing.host = agent.host if agent else existing.host
        existing.source = "dashboard"
        existing.block_type = "manual"
        existing.expires_at = expires_at
        existing.details = details
        if agent and not was_active:
            queued_command = True
        if agent and queued_command:
            _queue_command(
                db,
                agent=agent,
                action="block_ip",
                target=ip,
                payload=f"iptables -A INPUT -s {ip} -j DROP",
                created_by=user.username,
                reason=req.reason or "Manual block via dashboard",
                source="dashboard",
            )
        db.commit()
        publish_dashboard_refresh("blocked", ip=ip, action="block")
        return BlockIPResponse(
            success=True,
            message="IP already blocked" if was_active else "IP re-activated",
            ip=ip,
            expires_at=existing.expires_at,
        )

    db.add(
        BlockedIP(
            ip=ip,
            reason=req.reason or "Manual block via dashboard",
            active=True,
            agent_name=req.agent_name,
            host=agent.host if agent else None,
            source="dashboard",
            block_type="manual",
            created_by=user.username,
            expires_at=expires_at,
            details=details,
        )
    )
    if agent:
        _queue_command(
            db,
            agent=agent,
            action="block_ip",
            target=ip,
            payload=f"iptables -A INPUT -s {ip} -j DROP",
            created_by=user.username,
            reason=req.reason or "Manual block via dashboard",
            source="dashboard",
        )
    db.commit()
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="block_ip",
        target=ip,
        label="normal",
        details={
            "ip": ip,
            "agent_name": req.agent_name,
            "host": agent.host if agent else None,
            "reason": req.reason,
            "duration_minutes": req.duration_minutes,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "source": "dashboard",
            "block_type": "manual",
        },
    )
    db.commit()
    log.warning("🚫 Blocked IP: %s", ip)
    publish_dashboard_refresh("blocked", ip=ip, action="block")
    return BlockIPResponse(success=True, message=f"IP {ip} blocked", ip=ip, expires_at=expires_at)


@router.post("/unblock", response_model=BlockIPResponse, tags=["Blocking"])
def unblock_ip(req: UnblockIPRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    user = _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="unblock_ip", target=req.ip)
    _process_expired_blocks(db)
    ip = _normalise_ipv4(req.ip)
    agent = _get_agent(db, req.agent_name) if req.agent_name else None

    entry = db.query(BlockedIP).filter(BlockedIP.ip == ip, BlockedIP.active == True).first()
    if not entry:
        raise HTTPException(status_code=404, detail="IP not found in block list")
    entry.active = False
    entry.released_at = utc_now()
    entry.release_reason = req.reason or "Manual unblock via dashboard"
    if agent:
        _queue_command(
            db,
            agent=agent,
            action="unblock_ip",
            target=ip,
            payload=f"iptables -D INPUT -s {ip} -j DROP",
            created_by=user.username,
            reason=req.reason or "Manual unblock via dashboard",
            source="dashboard",
        )
    db.commit()
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="unblock_ip",
        target=ip,
        label="normal",
        details={
            "ip": ip,
            "agent_name": req.agent_name,
            "host": agent.host if agent else entry.host,
            "reason": req.reason,
            "source": "dashboard",
            "block_type": entry.block_type,
        },
    )
    db.commit()
    log.info("✅ Unblocked IP: %s", ip)
    publish_dashboard_refresh("blocked", ip=ip, action="unblock")
    return BlockIPResponse(success=True, message=f"IP {ip} unblocked", ip=ip)


@router.get("/blocked", response_model=List[BlockedIPOut], tags=["Blocking"])
def get_blocked_ips(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="blocked_ip_read", target="blocked")
    _process_expired_blocks(db)
    return (
        db.query(BlockedIP)
        .filter(BlockedIP.active == True)
        .order_by(BlockedIP.blocked_at.desc())
        .all()
    )


@router.get("/blocked/export", response_model=BlockedIPExportOut, tags=["Blocking"])
def export_blocked_ips(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="blocked_ip_export", target="blocked")
    _process_expired_blocks(db)
    blocked = (
        db.query(BlockedIP)
        .filter(BlockedIP.active == True)
        .order_by(BlockedIP.blocked_at.asc())
        .all()
    )
    return BlockedIPExportOut(exported_at=utc_now(), count=len(blocked), blocked_ips=blocked)


@router.get("/stats", response_model=StatsOut, tags=["Dashboard"])
def get_stats(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, SECURITY_ROLES, db=db, action="stats_read", target="dashboard")
    _process_expired_blocks(db)
    agents = db.query(AgentStatus).all()
    total = db.query(LogEntry).count()
    attacks = db.query(LogEntry).filter(LogEntry.status == "Attack").count()
    open_alerts = (
        db.query(LogEntry)
        .filter(LogEntry.status == "Attack", LogEntry.review_status.in_(["new", "acknowledged"]))
        .count()
    )
    reviewed_alerts = (
        db.query(LogEntry)
        .filter(LogEntry.status == "Attack", LogEntry.review_status.in_(["resolved", "false_positive"]))
        .count()
    )
    blocked = db.query(BlockedIP).filter(BlockedIP.active == True).count()
    active_agents = sum(
        1
        for agent in agents
        if agent.role not in SYSTEM_AGENT_ROLES and _agent_display_status(agent) == "active"
    )
    logs_by_type = {"auth": 0, "web": 0, "syslog": 0, "audit": 0}
    for log_type, count in (
        db.query(LogEntry.log_type, func.count(LogEntry.id))
        .filter(LogEntry.log_type.isnot(None))
        .group_by(LogEntry.log_type)
        .all()
    ):
        if log_type:
            logs_by_type[str(log_type)] = int(count)
    heartbeat_events = sum(agent.heartbeat_count or 0 for agent in agents)
    rate = round(attacks / total, 4) if total else 0.0
    return StatsOut(
        total_logs=total,
        total_attacks=attacks,
        open_alerts=open_alerts,
        reviewed_alerts=reviewed_alerts,
        blocked_ips=blocked,
        active_agents=active_agents,
        heartbeat_events=heartbeat_events,
        detection_rate=rate,
        logs_by_type=logs_by_type,
    )


@router.get("/health", response_model=HealthOut, tags=["System"])
def get_health(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    return HealthOut(
        status="ok",
        simulator_enabled=ENABLE_SIMULATOR,
        engine_running=central_engine.running,
        database_ready=True,
    )


@router.get("/events/stream", tags=["System"])
async def live_event_stream(current_user: User = Depends(get_current_user)):
    _require_role(current_user, READ_ROLES, action="live_event_stream", target="dashboard")
    return StreamingResponse(
        stream_events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/commands", response_model=CommandOut, tags=["Commands"])
def create_command(req: CommandCreateRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    user = _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="command_create", target=req.target)
    _process_expired_blocks(db)
    _validate_command(req.action, req.target)
    agent = _get_agent(db, req.agent_name)
    command = Command(
        agent_name=agent.name,
        host=agent.host,
        action=req.action,
        target=req.target,
        payload=req.payload,
        created_by=user.username,
        reason=req.reason,
        source=req.source,
        correlation_id=str(uuid.uuid4()),
    )
    db.add(command)
    db.commit()
    db.refresh(command)
    # Keep blocked state in sync when commands are manually created
    if req.action in {"block_ip", "unblock_ip"} and req.target:
        try:
            ip = _normalise_ipv4(req.target)
        except HTTPException:
            ip = req.target
        if req.action == "block_ip":
            expires_at = None
            if getattr(req, "duration_minutes", None):
                expires_at = utc_now() + timedelta(minutes=int(req.duration_minutes))
            existing = db.query(BlockedIP).filter(BlockedIP.ip == ip).first()
            block_details = _blocked_ip_details(
                ip=ip,
                reason=req.reason or "Manual block via command",
                agent_name=req.agent_name,
                host=agent.host,
                source=req.source,
                block_type="manual",
                created_by=user.username,
                duration_minutes=req.duration_minutes,
                expires_at=expires_at,
            )
            if existing:
                existing.active = True
                existing.blocked_at = utc_now()
                existing.created_by = user.username
                existing.reason = req.reason or existing.reason
                existing.agent_name = req.agent_name
                existing.host = agent.host
                existing.source = req.source
                existing.block_type = "manual"
                existing.expires_at = expires_at
                existing.details = block_details
            else:
                db.add(
                    BlockedIP(
                        ip=ip,
                        reason=req.reason or "Manual block via command",
                        active=True,
                        agent_name=req.agent_name,
                        host=agent.host,
                        source=req.source,
                        block_type="manual",
                        created_by=user.username,
                        expires_at=expires_at,
                        details=block_details,
                    )
                )
        else:  # unblock
            entry = db.query(BlockedIP).filter(BlockedIP.ip == ip, BlockedIP.active == True).first()
            if entry:
                entry.active = False
                entry.released_at = utc_now()
                entry.release_reason = req.reason or "Manual unblock via command"
                entry.details = _blocked_ip_details(
                    ip=ip,
                    reason=entry.reason,
                    agent_name=entry.agent_name,
                    host=entry.host,
                    source=entry.source,
                    block_type=entry.block_type,
                    created_by=entry.created_by,
                    release_reason=entry.release_reason,
                )
    db.commit()
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="command_create",
        target=command.target,
        label="normal",
        details={
            "command_id": command.id,
            "agent_name": command.agent_name,
            "action": command.action,
            "source": command.source,
        },
    )
    db.commit()
    publish_dashboard_refresh("commands", agent_name=command.agent_name, action=command.action)
    return command


@router.get("/commands", response_model=List[CommandOut], tags=["Commands"])
def get_commands(agent_name: str | None = None, status: str | None = None, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="command_read", target=agent_name or status or "commands")
    _process_expired_blocks(db)
    query = db.query(Command).order_by(Command.id.desc())
    if agent_name:
        query = query.filter(Command.agent_name == agent_name)
    if status:
        query = query.filter(Command.status == status)
    return query.limit(100).all()


@router.get("/commands/export", response_model=CommandExportOut, tags=["Commands"])
def export_commands(agent_name: str | None = None, status: str | None = None, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="command_export", target=agent_name or status or "commands")
    _process_expired_blocks(db)
    query = db.query(Command).order_by(Command.id.asc())
    if agent_name:
        query = query.filter(Command.agent_name == agent_name)
    if status:
        query = query.filter(Command.status == status)
    commands = query.limit(1000).all()
    return CommandExportOut(exported_at=utc_now(), count=len(commands), commands=commands)


@router.get("/agents/{agent_name}/commands", response_model=List[CommandOut], tags=["Commands"])
def poll_commands(
    agent_name: str,
    x_agent_token: str = Header(..., alias="X-Agent-Token"),
    db: Session = Depends(get_db),
):
    agent = _verify_agent(agent_name, x_agent_token, db)
    now = utc_now()
    agent.last_seen = now
    agent.last_command_poll = now
    agent.status = "error" if agent.last_error else "active"
    agent.started_at = agent.started_at or now
    _process_expired_blocks(db)

    commands = (
        db.query(Command)
        .filter(Command.agent_name == agent_name, Command.status == "pending")
        .order_by(Command.id.asc())
        .limit(20)
        .all()
    )
    for command in commands:
        command.status = "dispatched"
        command.dispatched_at = utc_now()
        command.lock_token = str(uuid.uuid4())
        command.locked_at = utc_now()
    db.commit()
    if commands:
        _append_audit_event(
            db,
            actor=agent_name,
            actor_role=agent.role,
            action="command_dispatch",
            target=agent_name,
            label="normal",
            details={"command_ids": [command.id for command in commands]},
        )
        db.commit()
    else:
        db.commit()
    return commands


@router.post("/agents/{agent_name}/results", response_model=CommandResultResponse, tags=["Commands"])
def submit_command_result(
    agent_name: str,
    req: CommandResultRequest,
    db: Session = Depends(get_db),
):
    _verify_agent(agent_name, req.token, db)
    command = db.query(Command).filter(Command.id == req.command_id, Command.agent_name == agent_name).first()
    if not command:
        raise HTTPException(status_code=404, detail="Command not found")
    if command.status != "dispatched" or not command.lock_token:
        raise HTTPException(status_code=409, detail="Command is not locked for execution")
    if not req.lock_token or req.lock_token != command.lock_token:
        raise HTTPException(status_code=403, detail="Invalid command lock token")
    command.status = "completed" if req.success else "failed"
    command.result = req.output
    command.executed_at = utc_now()
    command.lock_token = None
    db.commit()
    _append_audit_event(
        db,
        actor=agent_name,
        actor_role="agent",
        action="command_result",
        target=str(command.id),
        label="normal" if req.success else "suspicious",
        details={
            "success": req.success,
            "status": command.status,
        },
    )
    db.commit()
    return CommandResultResponse(success=True, command_id=command.id, status=command.status)


@router.post("/auth/login", response_model=LoginResponse, tags=["Auth"])
def login_user(req: LoginRequest, response: Response, db: Session = Depends(get_db)):
    normalized_identifier = _normalise_login_identifier(req.identifier)
    if not normalized_identifier:
        raise HTTPException(status_code=400, detail="Identifier is required")

    user = (
        db.query(User)
        .filter(
            or_(
                func.lower(User.username) == normalized_identifier,
                func.lower(User.email) == normalized_identifier,
            )
        )
        .first()
    )
    lockout_key = _login_lockout_key(user, req.identifier)
    lockout_state = _get_login_lockout(db, lockout_key)
    now = utc_now()
    lockout_until = _utc_datetime(lockout_state.lockout_until)
    if lockout_until and lockout_until <= now:
        lockout_state.lockout_until = None
        lockout_state.failed_attempts = 0
        lockout_until = None

    def deny_login(
        *,
        reason: str,
        actor: str,
        actor_role: str,
        target: str,
        status_code: int,
        consecutive_failures: int,
    ) -> None:
        details = {
            "identifier": req.identifier,
            "reason": reason,
            "consecutive_failures": consecutive_failures,
            "lockout_level": lockout_state.lockout_level,
        }
        if user:
            details.update(
                {
                    "user_id": user.id,
                    "username": user.username,
                    "email": user.email,
                }
            )
        if lockout_state.lockout_until:
            retry_after_seconds = max(1, int((_utc_datetime(lockout_state.lockout_until) - now).total_seconds()))
            details.update(
                {
                    "lockout_until": lockout_state.lockout_until.isoformat(),
                    "retry_after_seconds": retry_after_seconds,
                }
            )
            _commit_audit_event(
                db,
                actor=actor,
                actor_role=actor_role,
                action="login",
                target=target,
                outcome="denied",
                label="suspicious",
                details=details,
            )
            raise HTTPException(
                status_code=status_code,
                detail={
                    "message": _format_lockout_message(retry_after_seconds),
                    "retry_after_seconds": retry_after_seconds,
                    "lockout_until": lockout_state.lockout_until.isoformat(),
                    "consecutive_failures": consecutive_failures,
                    "lockout_level": lockout_state.lockout_level,
                },
            )

        _commit_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="login",
            target=target,
            outcome="failed",
            label="suspicious",
            details=details,
        )
        raise HTTPException(status_code=status_code, detail="Invalid credentials")

    if lockout_until and lockout_until > now:
        lockout_state.last_failed_at = now
        retry_after_seconds = max(1, int((lockout_until - now).total_seconds()))
        actor = user.username if user else req.identifier
        actor_role = user.role if user else "anonymous"
        _commit_audit_event(
            db,
            actor=actor,
            actor_role=actor_role,
            action="login",
            target=user.email if user else req.identifier,
            outcome="denied",
            label="suspicious",
            details={
                "identifier": req.identifier,
                "reason": "temporary_lockout",
                "retry_after_seconds": retry_after_seconds,
                "lockout_until": lockout_until.isoformat(),
                "consecutive_failures": LOGIN_FAILURE_LIMIT,
                "lockout_level": lockout_state.lockout_level,
            },
        )
        raise HTTPException(
            status_code=423,
            detail={
                "message": _format_lockout_message(retry_after_seconds),
                "retry_after_seconds": retry_after_seconds,
                "lockout_until": lockout_until.isoformat(),
                "consecutive_failures": LOGIN_FAILURE_LIMIT,
                "lockout_level": lockout_state.lockout_level,
            },
        )

    if not user:
        lockout_state.failed_attempts = (lockout_state.failed_attempts or 0) + 1
        lockout_state.last_failed_at = now
        consecutive_failures = lockout_state.failed_attempts
        if lockout_state.failed_attempts >= LOGIN_FAILURE_LIMIT:
            lockout_state.lockout_level = (lockout_state.lockout_level or 0) + 1
            lockout_minutes = _lockout_minutes(lockout_state.lockout_level)
            lockout_state.lockout_until = now + timedelta(minutes=lockout_minutes)
            lockout_state.failed_attempts = 0
            deny_login(
                reason="unknown_identifier",
                actor=req.identifier,
                actor_role="anonymous",
                target=req.identifier,
                status_code=423,
                consecutive_failures=consecutive_failures,
            )
        deny_login(
            reason="unknown_identifier",
            actor=req.identifier,
            actor_role="anonymous",
            target=req.identifier,
            status_code=401,
            consecutive_failures=consecutive_failures,
        )

    if not verify_password(req.password, user.password_salt, user.password_hash):
        lockout_state.failed_attempts = (lockout_state.failed_attempts or 0) + 1
        lockout_state.last_failed_at = now
        consecutive_failures = lockout_state.failed_attempts
        if lockout_state.failed_attempts >= LOGIN_FAILURE_LIMIT:
            lockout_state.lockout_level = (lockout_state.lockout_level or 0) + 1
            lockout_minutes = _lockout_minutes(lockout_state.lockout_level)
            lockout_state.lockout_until = now + timedelta(minutes=lockout_minutes)
            lockout_state.failed_attempts = 0
            deny_login(
                reason="invalid_password",
                actor=user.username,
                actor_role=user.role,
                target=user.email,
                status_code=423,
                consecutive_failures=consecutive_failures,
            )
        deny_login(
            reason="invalid_password",
            actor=user.username,
            actor_role=user.role,
            target=user.email,
            status_code=401,
            consecutive_failures=consecutive_failures,
        )

    lockout_state.failed_attempts = 0
    lockout_state.lockout_level = 0
    lockout_state.lockout_until = None
    lockout_state.last_success_at = now

    token = _issue_user_session(user, db)
    _set_session_cookie(response, token)
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="login",
        target=user.email,
        label="normal",
        details={"identifier": req.identifier},
    )
    db.commit()
    return LoginResponse(
        username=user.username,
        email=user.email,
        role=user.role,
        token=token,
        message="Login successful",
    )


@router.get("/auth/providers", response_model=AuthProvidersOut, tags=["Auth"])
def get_auth_providers():
    return AuthProvidersOut(
        local=True,
        oidc=_is_oidc_configured(),
        oidc_start_path="/auth/oidc/start" if _is_oidc_configured() else None,
    )


@router.get("/auth/oidc/start", tags=["Auth"])
def start_oidc_login():
    metadata = _load_oidc_metadata()
    state = generate_secret_token()
    nonce = generate_secret_token()
    params = {
        "client_id": OIDC_CLIENT_ID,
        "response_type": "code",
        "scope": OIDC_SCOPES,
        "redirect_uri": OIDC_REDIRECT_URI,
        "state": state,
        "nonce": nonce,
    }
    auth_url = f"{metadata['authorization_endpoint']}?{urlencode(params)}"
    response = RedirectResponse(url=auth_url, status_code=302)
    _set_oidc_state_cookie(response, state, nonce)
    return response


@router.get("/auth/oidc/callback", tags=["Auth"])
def oidc_callback(
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    oidc_state_cookie: str | None = Cookie(default=None, alias=OIDC_STATE_COOKIE_NAME),
    db: Session = Depends(get_db),
):
    if not code:
        raise HTTPException(status_code=400, detail="Missing OIDC code")
    if not state or not oidc_state_cookie:
        raise HTTPException(status_code=401, detail="Missing OIDC state")

    state_payload = _decode_oidc_state_cookie(oidc_state_cookie)
    if not state_payload:
        raise HTTPException(status_code=401, detail="Invalid OIDC state")

    if state_payload.get("state") != state:
        raise HTTPException(status_code=401, detail="OIDC state mismatch")

    metadata = _load_oidc_metadata()
    token_request = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": OIDC_REDIRECT_URI,
        "client_id": OIDC_CLIENT_ID,
    }
    if OIDC_CLIENT_SECRET:
        token_request["client_secret"] = OIDC_CLIENT_SECRET
    try:
        token_body = urlencode(token_request).encode("utf-8")
        token_request_obj = Request(
            metadata["token_endpoint"],
            data=token_body,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        with urlopen(token_request_obj, timeout=10.0) as response:
            token_payload = json.load(response)
    except (UrlHTTPError, URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=401, detail="OIDC token exchange failed") from exc

    claims = _decode_oidc_token_claims(token_payload.get("id_token"))
    if claims.get("nonce") and claims.get("nonce") != state_payload.get("nonce"):
        raise HTTPException(status_code=401, detail="OIDC nonce mismatch")

    userinfo_endpoint = metadata.get("userinfo_endpoint")
    access_token = token_payload.get("access_token")
    if userinfo_endpoint and access_token:
        try:
            userinfo_request = Request(
                userinfo_endpoint,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {access_token}",
                },
            )
            with urlopen(userinfo_request, timeout=10.0) as response:
                userinfo_payload = json.load(response)
            if isinstance(userinfo_payload, dict):
                claims.update(userinfo_payload)
        except (UrlHTTPError, URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=401, detail="OIDC userinfo lookup failed") from exc

    user = _upsert_oidc_user(db, claims)
    token = _issue_user_session(user, db)
    response = RedirectResponse(url=FRONTEND_URL, status_code=302)
    _set_session_cookie(response, token)
    _clear_oidc_state_cookie(response)
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="oidc_login",
        target=user.email,
        label="normal",
        details={
            "issuer": OIDC_ISSUER,
            "subject": str(claims.get("sub") or ""),
        },
    )
    db.commit()
    return response


@router.get("/auth/me", response_model=LoginResponse, tags=["Auth"])
def current_session_user(current_user: User = Depends(get_current_user)):
    return LoginResponse(
        username=current_user.username,
        email=current_user.email,
        role=current_user.role,
        token=current_user.session_token or "",
        message="Session active",
    )


@router.post("/auth/logout", response_model=LogoutResponse, tags=["Auth"])
def logout_user(response: Response, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user = _require_user(current_user)
    _append_audit_event(
        db,
        actor=user.username,
        actor_role=user.role,
        action="logout",
        target=user.email,
        label="normal",
    )
    current_user.session_token = None
    current_user.token_last_used = None
    db.commit()
    _clear_session_cookie(response)
    return LogoutResponse(success=True, message="Logout successful")


@router.delete("/logs", tags=["Logs"])
def clear_logs(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    admin = _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="clear_logs", target="logs")
    counts = {
        "logs": db.query(LogEntry).count(),
        "raw_logs": db.query(RawLog).count(),
    }
    db.query(LogEntry).delete()
    db.query(RawLog).delete()
    db.commit()
    _append_audit_event(
        db,
        actor=admin.username,
        actor_role=admin.role,
        action="clear_logs",
        target="logs",
        label="normal",
        details=counts,
    )
    db.commit()
    publish_dashboard_refresh("logs", action="clear")
    return {"success": True, "message": "All logs cleared"}


@router.get("/audit", response_model=List[AuditEventOut], tags=["Audit"])
def get_audit_events(limit: int = 200, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    _require_role(current_user, ADMIN_ONLY_ROLES, db=db, action="audit_read", target="audit")
    return db.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit).all()
