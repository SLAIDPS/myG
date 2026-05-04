from __future__ import annotations

import logging
import ssl
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
import traceback
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from central.api.agents import router as agents_router
from central.api.ai import router as ai_router
from central.api.alerts import router as alerts_router
from central.api.alerts_manage import router as alerts_manage_router
from central.api.audit_trail import router as audit_router
from central.api.auth import router as auth_router
from central.api.blocked_ips import router as blocked_ips_router
from central.api.commands import router as commands_router
from central.api.config_mgmt import router as config_router
from central.api.exports import router as exports_router
from central.api.logs import router as logs_router
from central.api.ml_model import router as ml_model_router
from central.api.network import router as network_router
from central.api.stats import router as stats_router
from central.api.users import router as users_router
from central.api.ws import router as ws_router
from central.config import API_HOST, API_PORT, DB_WORKERS, LOG_LEVEL, ML_WORKERS, REQUIRE_CLIENT_CERT, RULE_WORKERS, SSL_CA_CERTS, SSL_CERTFILE, SSL_KEYFILE
from central.middleware.rate_limit import RateLimiter
from central.runtime import CentralRuntime


logging.basicConfig(
    level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    runtime = CentralRuntime()
    app.state.runtime = runtime
    app.state.queues = runtime.queues
    app.state.store = runtime.store
    app.state.verifier = runtime.verifier
    app.state.events = runtime.events
    app.state.rate_limiter = RateLimiter()
    await runtime.start(rule_workers=RULE_WORKERS, ml_workers=ML_WORKERS, db_workers=DB_WORKERS)
    yield
    await runtime.stop()


app = FastAPI(title="SLAID Central Server", version="0.1.0", lifespan=lifespan)
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logging.error("Unhandled exception: %s\n%s", str(exc), traceback.format_exc())
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal Server Error", "message": str(exc)},
    )


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(logs_router)
app.include_router(agents_router)
app.include_router(alerts_router)
app.include_router(alerts_manage_router)
app.include_router(auth_router)
app.include_router(blocked_ips_router)
app.include_router(users_router)
app.include_router(audit_router)
app.include_router(commands_router)
app.include_router(config_router)
app.include_router(exports_router)
app.include_router(ml_model_router)
app.include_router(network_router)
app.include_router(stats_router)
app.include_router(ai_router)
app.include_router(ws_router)


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.get("/api/v1/health")
async def api_health():
    return {
        "status": "ok",
        "queues": app.state.queues.snapshot(),
        "workers": {
            "rule": RULE_WORKERS,
            "ml": ML_WORKERS,
            "db": DB_WORKERS,
        },
    }


if __name__ == "__main__":
    ssl_kwargs = {}
    if Path(SSL_CERTFILE).exists() and Path(SSL_KEYFILE).exists():
      ssl_kwargs = {
          "ssl_certfile": SSL_CERTFILE,
          "ssl_keyfile": SSL_KEYFILE,
      }
      if REQUIRE_CLIENT_CERT:
          ssl_kwargs["ssl_cert_reqs"] = ssl.CERT_REQUIRED
      if SSL_CA_CERTS and Path(SSL_CA_CERTS).exists():
          ssl_kwargs["ssl_ca_certs"] = SSL_CA_CERTS
    uvicorn.run("central.main:app", host=API_HOST, port=API_PORT, reload=False, **ssl_kwargs)
