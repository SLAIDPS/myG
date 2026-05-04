from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from central.middleware.rbac import require_permission


router = APIRouter(prefix="/api/v1/network", tags=["network"])


@router.get("")
async def get_network_view(request: Request, _user=Depends(require_permission("N1"))):
    agents = await request.app.state.store.list_agents()
    blocked = await request.app.state.store.list_blocked_ips(status="active")
    return {
        "central": {"name": "central", "status": "online"},
        "agents": [
            {
                "agent_id": agent.get("agent_id"),
                "campus": agent.get("campus"),
                "status": agent.get("status"),
                "hostname": agent.get("hostname"),
            }
            for agent in agents
        ],
        "blocked_ips": blocked,
    }
