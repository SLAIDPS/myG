from pathlib import Path
import sys
from datetime import UTC, datetime

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fastapi import FastAPI
from fastapi.testclient import TestClient

from central.api.agents import router as agents_router
from central.api.ai import router as ai_router
from central.api.alerts import router as alerts_router
from central.api.alerts_manage import router as alerts_manage_router
from central.api.auth import router as auth_router
from central.api.blocked_ips import router as blocked_ips_router
from central.api.commands import router as commands_router
from central.api.exports import router as exports_router
from central.api.logs import router as logs_router
from central.api.network import router as network_router
from central.api.stats import router as stats_router
from central.auth import create_access_token
from central.store import InMemoryStore
from central.workers.ml_engine import MLEngine
from central.workers.rule_engine import RuleEngine
from central.ws import EventBus


class _RateLimiter:
    def check(self, *_args, **_kwargs):
        return None


class _Runtime:
    def __init__(self):
        self.ml_engine = MLEngine()
        self.rule_engine = RuleEngine(stats=self.ml_engine.stats)


def _app():
    app = FastAPI()
    for router in (
        agents_router,
        ai_router,
        alerts_router,
        alerts_manage_router,
        auth_router,
        blocked_ips_router,
        commands_router,
        exports_router,
        logs_router,
        network_router,
        stats_router,
    ):
        app.include_router(router)
    app.state.store = InMemoryStore()
    app.state.events = EventBus()
    app.state.runtime = _Runtime()
    app.state.rate_limiter = _RateLimiter()
    return app


def _auth(username: str, role: str):
    return {"Authorization": f"Bearer {create_access_token(username, role)}"}


def test_restored_admin_and_ai_workflow():
    app = _app()
    client = TestClient(app)
    admin_headers = _auth("admin", "admin")

    import asyncio

    async def seed():
        raw_log_doc = await app.state.store.store_raw_log(
            {
                "agent_id": "agent-1",
                "campus": "hq",
                "log_type": "web",
                "timestamp": datetime.now(UTC).isoformat(),
                "received_at": datetime.now(UTC),
                "raw_message": "GET /../../etc/passwd",
                "log_data": {
                    "log_type": "web",
                    "timestamp": datetime.now(UTC).isoformat(),
                    "raw_message": "GET /../../etc/passwd",
                    "ip": "203.0.113.10",
                    "url": "/../../etc/passwd",
                    "userAgent": "curl/8.0",
                },
            }
        )
        await app.state.store.store_log(
            {
                "verified_agent_id": "agent-1",
                "verified_campus": "hq",
                "received_at": datetime.now(UTC),
                "timestamp": datetime.now(UTC).isoformat(),
                "log_type": "web",
                "log_data": raw_log_doc["log_data"],
                "raw_log_id": raw_log_doc["raw_log_id"],
                "detection_result": "Attack",
                "severity": "critical",
                "threat_score": 94,
            }
        )
        await app.state.store.store_alert(
            {
                "agent_id": "agent-1",
                "severity": "critical",
                "threat_score": 94,
                "detection_result": "Attack",
                "title": "Traversal",
                "description": "Traversal detected",
                "status": "new",
                "assigned_to": None,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
                "raw_log_id": raw_log_doc["raw_log_id"],
            }
        )

    asyncio.run(seed())

    register_response = client.post(
        "/api/v1/agents/register",
        json={"agent_id": "agent-1", "campus": "hq", "hostname": "sensor-01", "role": "host_sensor"},
        headers=admin_headers,
    )
    assert register_response.status_code == 200
    assert register_response.json()["agent_id"] == "agent-1"

    stats_response = client.get("/api/v1/stats", headers=admin_headers)
    assert stats_response.status_code == 200
    assert stats_response.json()["total_logs"] == 1
    assert stats_response.json()["attack_count"] == 1

    blocked_create = client.post(
        "/api/v1/blocked-ips",
        json={"ip": "203.0.113.10", "source": "ai_recommendation", "agent_id": "agent-1"},
        headers=admin_headers,
    )
    assert blocked_create.status_code == 200
    assert blocked_create.json()["blocked_ip"]["ip"] == "203.0.113.10"

    blocked_list = client.get("/api/v1/blocked-ips", headers=admin_headers)
    assert blocked_list.status_code == 200
    assert len(blocked_list.json()) == 1

    raw_logs = client.get("/api/v1/raw-logs", headers=admin_headers)
    assert raw_logs.status_code == 200
    assert raw_logs.json()[0]["agent_id"] == "agent-1"

    analysis = client.post(
        "/api/v1/ai/analyze",
        json={"raw_log_id": raw_logs.json()[0]["raw_log_id"], "agent_id": "agent-1"},
        headers=admin_headers,
    )
    assert analysis.status_code == 200
    assert analysis.json()["recommendation"]["action"] in {"block_ip", "observe"}

    export_job = client.post("/api/v1/export/logs", json={"format": "json", "filters": {}}, headers=admin_headers)
    assert export_job.status_code == 200
    assert export_job.json()["status"] == "completed"
    assert export_job.json()["count"] == 1

    rotate = client.post("/api/v1/agents/agent-1/rotate-secret", headers=admin_headers)
    assert rotate.status_code == 200
    assert rotate.json()["agent_secret"]

    revoke = client.post("/api/v1/agents/agent-1/revoke", json={"reason": "retired"}, headers=admin_headers)
    assert revoke.status_code == 200
    assert revoke.json()["status"] == "revoked"

    unblock = client.delete("/api/v1/blocked-ips/203.0.113.10", headers=admin_headers)
    assert unblock.status_code == 200
    assert unblock.json()["blocked_ip"]["status"] == "released"
