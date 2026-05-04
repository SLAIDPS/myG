from __future__ import annotations

import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
# Models ship inside the repo under "ai model/" by default.
# Override with SLAID_MODEL_DIR to point elsewhere in production.
_REPO_MODEL_DIR = BASE_DIR.parent / "ai model"
DEFAULT_MODEL_DIR = _REPO_MODEL_DIR if _REPO_MODEL_DIR.is_dir() else Path("/home/amare/ai model")
MODEL_DIR = Path(os.getenv("SLAID_MODEL_DIR", str(DEFAULT_MODEL_DIR)))

API_HOST = os.getenv("SLAID_CENTRAL_HOST", "0.0.0.0")
API_PORT = int(os.getenv("SLAID_CENTRAL_PORT", "8443"))
LOG_LEVEL = os.getenv("SLAID_CENTRAL_LOG_LEVEL", "INFO")
JWT_SECRET = os.getenv("SLAID_JWT_SECRET", "change-this-jwt-secret")
JWT_ALGORITHM = os.getenv("SLAID_JWT_ALGORITHM", "HS256")
JWT_EXPIRE_MINUTES = int(os.getenv("SLAID_JWT_EXPIRE_MINUTES", "60"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("SLAID_RATE_LIMIT_PER_MINUTE", "120"))

MONGO_URI = os.getenv("SLAID_MONGO_URI", "mongodb://127.0.0.1:27017")
MONGO_DB_NAME = os.getenv("SLAID_MONGO_DB", "slaid")
ALLOW_MEMORY_STORE = os.getenv("SLAID_ALLOW_MEMORY_STORE", "false").lower() == "true"

QUEUE_MAXSIZE = int(os.getenv("SLAID_QUEUE_MAXSIZE", "50000"))
RULE_WORKERS = int(os.getenv("SLAID_RULE_WORKERS", "4"))
ML_WORKERS = int(os.getenv("SLAID_ML_WORKERS", "2"))
DB_WORKERS = int(os.getenv("SLAID_DB_WORKERS", "2"))

HMAC_SHARED_SECRET = os.getenv("SLAID_HMAC_SECRET", "change-me")
HEARTBEAT_GAP_SECONDS = int(os.getenv("SLAID_HEARTBEAT_GAP_SECONDS", "30"))
HEALTH_CHECK_INTERVAL_SECONDS = int(os.getenv("SLAID_HEALTH_CHECK_INTERVAL_SECONDS", "10"))
OFFSET_JUMP_THRESHOLD_BYTES = int(os.getenv("SLAID_OFFSET_JUMP_THRESHOLD_BYTES", str(100 * 1024)))
SEEN_BATCH_TTL_SECONDS = int(os.getenv("SLAID_SEEN_BATCH_TTL_SECONDS", "3600"))

SSL_CERTFILE = os.getenv("SLAID_SSL_CERTFILE", str(BASE_DIR / "ssl" / "central.crt"))
SSL_KEYFILE = os.getenv("SLAID_SSL_KEYFILE", str(BASE_DIR / "ssl" / "central.key"))
SSL_CA_CERTS = os.getenv("SLAID_SSL_CA_CERTS", str(BASE_DIR / "ssl" / "ca.crt"))
REQUIRE_CLIENT_CERT = os.getenv("SLAID_REQUIRE_CLIENT_CERT", "false").lower() == "true"

AE_MODEL_PATH = Path(os.getenv("SLAID_AE_MODEL_PATH", str(MODEL_DIR / "ae.keras")))
GBM_MODEL_PATH = Path(os.getenv("SLAID_GBM_MODEL_PATH", str(MODEL_DIR / "gbm.pkl")))
SCALER_PATH = Path(os.getenv("SLAID_SCALER_PATH", str(MODEL_DIR / "scaler.pkl")))
ENCODERS_PATH = Path(os.getenv("SLAID_ENCODERS_PATH", str(MODEL_DIR / "encoders.pkl")))
STATS_PATH = Path(os.getenv("SLAID_STATS_PATH", str(MODEL_DIR / "stats.json")))

DEFAULT_ADMIN_USERNAME = os.getenv("SLAID_ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("SLAID_ADMIN_PASSWORD", "Admin@12345!")
DEFAULT_ADMIN_EMAIL = os.getenv("SLAID_ADMIN_EMAIL", "admin@slaid.local")
DEFAULT_SECURITY_USERNAME = os.getenv("SLAID_SECURITY_USERNAME", "secops")
DEFAULT_SECURITY_PASSWORD = os.getenv("SLAID_SECURITY_PASSWORD", "Security@12345!")
DEFAULT_SECURITY_EMAIL = os.getenv("SLAID_SECURITY_EMAIL", "secops@slaid.local")
