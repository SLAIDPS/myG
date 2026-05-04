# ─────────────────────────────────────────────
#  SLAID — Global Configuration
# ─────────────────────────────────────────────

import os
from urllib.parse import urlsplit


DEFAULT_CORS_ORIGINS = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
)

PRIVATE_NETWORK_ORIGIN_REGEX = (
    r"^https?://(?:"
    r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0)"
    r"|(?:10(?:\.\d{1,3}){3})"
    r"|(?:192\.168(?:\.\d{1,3}){2})"
    r"|(?:172\.(?:1[6-9]|2\d|3[0-1])(?:\.\d{1,3}){2})"
    r")(?::\d+)?$"
)


def _normalise_origin(value: str | None) -> str | None:
    if not value:
        return None
    parsed = urlsplit(value.strip())
    if not parsed.scheme or not parsed.netloc:
        return None
    return f"{parsed.scheme}://{parsed.netloc}"


def _split_origin_list(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _build_cors_allowed_origins(frontend_url: str, extra_origins: str | None) -> list[str]:
    allowed: list[str] = []
    seen: set[str] = set()
    for candidate in [*DEFAULT_CORS_ORIGINS, frontend_url, *_split_origin_list(extra_origins)]:
        origin = _normalise_origin(candidate)
        if origin and origin not in seen:
            allowed.append(origin)
            seen.add(origin)
    return allowed

# ── Database ──────────────────────────────────
# The shipped stack now runs PostgreSQL by default via environment/templates,
# but SQLite remains a safe fallback for local tests.
DATABASE_URL = os.getenv("SLAID_DB_URL", "sqlite:///./slaid.db")
FRONTEND_URL = os.getenv("SLAID_FRONTEND_URL", "http://127.0.0.1:5173")
CORS_ALLOWED_ORIGINS = _build_cors_allowed_origins(
    FRONTEND_URL,
    os.getenv("SLAID_ALLOWED_ORIGINS", ""),
)
CORS_ALLOWED_ORIGIN_REGEX = os.getenv(
    "SLAID_ALLOWED_ORIGIN_REGEX",
    PRIVATE_NETWORK_ORIGIN_REGEX,
)
# Shared secret that agents use for the initial registration handshake.
AGENT_SHARED_TOKEN = os.getenv("SLAID_AGENT_MASTER_TOKEN", os.getenv("SLAID_AGENT_TOKEN", "slaid-demo-token"))
# Demo-friendly fallback: let a known agent bootstrap itself if the backend
# no longer has a row for it after a restart or database reset.
AUTO_ENROLL_UNKNOWN_AGENTS = os.getenv("SLAID_AUTO_ENROLL_UNKNOWN_AGENTS", "true").lower() == "true"

# ── API ───────────────────────────────────────
API_HOST = os.getenv("SLAID_HOST", "0.0.0.0")
API_PORT = int(os.getenv("SLAID_PORT", "8000"))

# ── Detection Engine ──────────────────────────
# Interval (seconds) between each simulated traffic burst
TRAFFIC_INTERVAL_SEC = float(os.getenv("SLAID_TRAFFIC_INTERVAL", "3"))

# Number of traffic events generated each burst
TRAFFIC_BURST_SIZE = int(os.getenv("SLAID_BURST_SIZE", "4"))
ENABLE_SIMULATOR = os.getenv("SLAID_ENABLE_SIMULATOR", "false").lower() == "true"
AUTO_BLOCK_DURATION_MINUTES = int(os.getenv("SLAID_AUTO_BLOCK_DURATION_MINUTES", "30"))

# Isolation Forest contamination — fraction expected to be anomalies
ISOLATION_CONTAMINATION = float(os.getenv("SLAID_CONTAMINATION", "0.15"))

# Threat score threshold above which an event is labelled "Attack"
THREAT_THRESHOLD = float(os.getenv("SLAID_THRESHOLD", "0.55"))

# ── Rule Engine ───────────────────────────────
# Hard-coded malicious ports (well-known exploit targets)
MALICIOUS_PORTS = {22, 23, 3389, 4444, 1337, 9999, 6666, 31337}

# Packets-per-second rate considered a DoS burst
DOS_RATE_THRESHOLD = 80

# ── Misc ──────────────────────────────────────
LOG_LEVEL = os.getenv("SLAID_LOG_LEVEL", "INFO")
MAX_LOGS_IN_MEMORY = 500      # cap kept in DB for small-scale demo
NORMAL_LOG_RETENTION_MINUTES = int(os.getenv("SLAID_NORMAL_RETENTION_MINUTES", "10"))
RAW_LOG_RETENTION_MINUTES = int(os.getenv("SLAID_RAW_LOG_RETENTION_MINUTES", "0"))
ENTERPRISE_ENROLLMENT_TOKEN = os.getenv("SLAID_ENTERPRISE_ENROLLMENT_TOKEN", AGENT_SHARED_TOKEN)
COLLECTOR_SHARED_TOKEN = os.getenv("SLAID_COLLECTOR_SHARED_TOKEN", AGENT_SHARED_TOKEN)
COLLECTOR_SPOOL_DIR = os.getenv("SLAID_COLLECTOR_SPOOL_DIR", "./collector-spool")
ENTERPRISE_DETECT_ONLY = os.getenv("SLAID_ENTERPRISE_DETECT_ONLY", "true").lower() == "true"
HOT_DATA_RETENTION_DAYS = int(os.getenv("SLAID_HOT_DATA_RETENTION_DAYS", "90"))
RAW_ARCHIVE_RETENTION_DAYS = int(os.getenv("SLAID_RAW_ARCHIVE_RETENTION_DAYS", "365"))
AGENT_STALE_SECONDS = int(os.getenv("SLAID_AGENT_STALE_SECONDS", "60"))
AGENT_OFFLINE_SECONDS = int(os.getenv("SLAID_AGENT_OFFLINE_SECONDS", "600"))
SESSION_IDLE_TIMEOUT_MINUTES = int(os.getenv("SLAID_SESSION_TIMEOUT_MINUTES", "720"))
SESSION_COOKIE_NAME = os.getenv("SLAID_SESSION_COOKIE_NAME", "slaid_session")
SESSION_COOKIE_SECURE = os.getenv("SLAID_SESSION_COOKIE_SECURE", "false").lower() == "true"
SESSION_COOKIE_SAMESITE = os.getenv("SLAID_SESSION_COOKIE_SAMESITE", "lax")
OIDC_ENABLED = os.getenv("SLAID_OIDC_ENABLED", "false").lower() == "true"
OIDC_ISSUER = os.getenv("SLAID_OIDC_ISSUER", "").rstrip("/")
OIDC_CLIENT_ID = os.getenv("SLAID_OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = os.getenv("SLAID_OIDC_CLIENT_SECRET", "")
OIDC_REDIRECT_URI = os.getenv("SLAID_OIDC_REDIRECT_URI", "http://127.0.0.1:8000/auth/oidc/callback")
OIDC_SCOPES = os.getenv("SLAID_OIDC_SCOPES", "openid email profile")
OIDC_STATE_COOKIE_NAME = os.getenv("SLAID_OIDC_STATE_COOKIE_NAME", "slaid_oidc_state")
OIDC_DEFAULT_ROLE = os.getenv("SLAID_OIDC_DEFAULT_ROLE", "security")
OIDC_ADMIN_GROUPS = {
    item.strip().lower()
    for item in os.getenv("SLAID_OIDC_ADMIN_GROUPS", "admin").split(",")
    if item.strip()
}
OIDC_SECURITY_GROUPS = {
    item.strip().lower()
    for item in os.getenv("SLAID_OIDC_SECURITY_GROUPS", "security").split(",")
    if item.strip()
}
DEFAULT_ADMIN_USERNAME = os.getenv("SLAID_ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_EMAIL = os.getenv("SLAID_ADMIN_EMAIL", "admin@slaid.local")
DEFAULT_ADMIN_PASSWORD = os.getenv("SLAID_ADMIN_PASSWORD", "Admin@12345!")
DEFAULT_SECURITY_USERNAME = os.getenv("SLAID_SECURITY_USERNAME", "secops")
DEFAULT_SECURITY_EMAIL = os.getenv("SLAID_SECURITY_EMAIL", "secops@slaid.local")
DEFAULT_SECURITY_PASSWORD = os.getenv("SLAID_SECURITY_PASSWORD", "Security@12345!")
