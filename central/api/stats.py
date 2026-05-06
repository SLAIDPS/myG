from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Request

from central.middleware.rbac import require_role


router = APIRouter(prefix="/api/v1/stats", tags=["stats"])


@router.get("")
async def get_stats(request: Request, _user=Depends(require_role("admin", "security_user"))):
    return await request.app.state.store.get_stats()

@router.get("/traffic")
async def get_traffic(request: Request, window_minutes: int = 15, _user=Depends(require_role("admin", "security_user"))):
    return await request.app.state.store.get_traffic_stats(window_minutes)


@router.get("/dashboard")
async def get_dashboard_stats(request: Request, _user=Depends(require_role("admin", "security_user"))):
    store = request.app.state.store
    stats = await store.get_stats()
    total_logs = int(stats.get("total_logs", 0))
    attack_count = int(stats.get("attack_count", 0))
    suspicious_count = int(stats.get("suspicious_count", 0))
    normal_count = max(total_logs - attack_count - suspicious_count, 0)

    agents_raw = await store.list_agents()
    agents: list[dict[str, Any]] = []
    for agent in agents_raw:
        last_seen = agent.get("last_heartbeat")
        if isinstance(last_seen, datetime):
            last_seen = last_seen.isoformat()
        agents.append({
            "agent_id": agent.get("agent_id"),
            "last_seen": last_seen,
            "logs_count": agent.get("logs_count", 0),
            "attack_count": agent.get("attack_count", 0),
            "suspicious_count": agent.get("suspicious_count", 0),
            "normal_count": agent.get("normal_count", 0),
            "status": agent.get("status"),
        })

    traffic_counts = stats.get("logs_by_type", {})
    traffic_types = ["auth", "web", "syslog", "windows_event", "journal"]
    traffic_by_type: dict[str, dict[str, int]] = {}
    for log_type in traffic_types:
        count = int(traffic_counts.get(log_type, 0))
        attacks = len(await store.list_logs(log_type=log_type, detection_result="Attack", limit=10000))
        traffic_by_type[log_type] = {"count": count, "attacks": attacks}

    return {
        "total_logs_count": total_logs,
        "attack_count": attack_count,
        "suspicious_count": suspicious_count,
        "normal_count": normal_count,
        "open_alerts_count": int(stats.get("alerts_count", 0)),
        "agent_count": len(agents_raw),
        "agents": sorted(agents, key=lambda item: item.get("last_seen") or "", reverse=True),
        "traffic_by_type": traffic_by_type,
        "traffic_timeline": await store.get_traffic_stats(60),
    }
