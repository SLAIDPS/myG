from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fastapi import FastAPI
from fastapi.testclient import TestClient

from central.api.audit_trail import router as audit_router
from central.api.logs import router as logs_router
from central.auth import create_access_token
from central.store import InMemoryStore


def _app():
    app = FastAPI()
    app.include_router(audit_router)
    app.include_router(logs_router)
    app.state.store = InMemoryStore()
    app.state.store.users = [
        {"user_id": "1", "username": "admin", "role": "admin", "is_active": True},
        {"user_id": "2", "username": "secops", "role": "security_user", "is_active": True},
    ]
    return app


def _auth(username: str, role: str):
    return {"Authorization": f"Bearer {create_access_token(username, role)}"}


def test_security_user_can_read_logs_but_not_audit():
    client = TestClient(_app())
    assert client.get("/api/v1/logs", headers=_auth("secops", "security_user")).status_code == 200
    assert client.get("/api/v1/audit", headers=_auth("secops", "security_user")).status_code == 403


def test_admin_can_view_audit():
    client = TestClient(_app())
    assert client.get("/api/v1/audit", headers=_auth("admin", "admin")).status_code == 200
