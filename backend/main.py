# ─────────────────────────────────────────────
#  SLAID — FastAPI Application Entry Point
# ─────────────────────────────────────────────

import asyncio
import logging
import uvicorn
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import (
    API_HOST,
    API_PORT,
    CORS_ALLOWED_ORIGIN_REGEX,
    CORS_ALLOWED_ORIGINS,
    LOG_LEVEL,
)
from database.db import init_db
from api.routes import router
from api.enterprise_routes import router as enterprise_router
from engine.central_engine import engine as central_engine
from utils.live_events import configure_event_loop

# ── Logging setup ─────────────────────────────
logging.basicConfig(
    level   = getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format  = "%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    datefmt = "%H:%M:%S",
)
log = logging.getLogger("slaid.main")


# ── App lifespan ──────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup → run engine → Shutdown → stop engine."""
    log.info("═" * 55)
    log.info("  SLAID  IDS/IPS System  v1.0.0  starting …")
    log.info("═" * 55)

    configure_event_loop(asyncio.get_running_loop())

    # 1. Initialise database tables
    init_db()
    log.info("✅ Database ready")

    # 2. Start the central engine (runs in background)
    await central_engine.start()

    yield   # ← app is running here

    # Shutdown
    await central_engine.stop()
    configure_event_loop(None)
    log.info("👋 SLAID shutdown complete")


# ── FastAPI app ───────────────────────────────

app = FastAPI(
    title       = "SLAID IDS/IPS",
    description = "Security Log AI Intrusion Detection & Prevention System",
    version     = "1.0.0",
    lifespan    = lifespan,
)

# ── CORS — allow the configured frontend plus local/LAN dev origins ──

app.add_middleware(
    CORSMiddleware,
    allow_origins     = CORS_ALLOWED_ORIGINS,
    allow_origin_regex = CORS_ALLOWED_ORIGIN_REGEX,
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)

# ── Mount routes ──────────────────────────────

app.include_router(router)
app.include_router(enterprise_router)


# ── Dev runner ────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host    = API_HOST,
        port    = API_PORT,
        reload  = False,   # reload=True breaks the async engine task
        log_level = LOG_LEVEL.lower(),
    )
