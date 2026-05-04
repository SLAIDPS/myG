from __future__ import annotations

from datetime import datetime, timezone


def build_heartbeat(agent_id: str, log_offsets: dict[str, int], startup_time: float) -> dict:
    now = datetime.now(timezone.utc)
    uptime_seconds = int(now.timestamp() - startup_time)
    return {
        "agent_id": agent_id,
        "log_offsets": log_offsets,
        "timestamp": now.isoformat(),
        "uptime_seconds": uptime_seconds,
    }
