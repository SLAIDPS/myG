from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime

from central.config import HEARTBEAT_GAP_SECONDS, HEALTH_CHECK_INTERVAL_SECONDS, OFFSET_JUMP_THRESHOLD_BYTES


class HealthChecker:
    def __init__(self, store) -> None:
        self.store = store
        self.task: asyncio.Task | None = None
        self.running = False

    async def start(self) -> None:
        if self.running:
            return
        self.running = True
        self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self.running = False
        if self.task:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task

    async def _run(self) -> None:
        while self.running:
            await self.check_agents()
            await asyncio.sleep(HEALTH_CHECK_INTERVAL_SECONDS)

    async def check_agents(self) -> None:
        now = datetime.now(UTC)
        for agent in await self.store.list_agents():
            findings = []
            last_heartbeat = agent.get("last_heartbeat")
            if isinstance(last_heartbeat, datetime) and (now - last_heartbeat).total_seconds() > HEARTBEAT_GAP_SECONDS:
                findings.append("heartbeat_gap")

            prev_offsets = agent.get("prev_offsets") or {}
            current_offsets = agent.get("log_offsets") or {}
            for source, current in current_offsets.items():
                previous = prev_offsets.get(source)
                if isinstance(current, (int, float)) and isinstance(previous, (int, float)):
                    if current < previous:
                        findings.append(f"offset_decrease:{source}")
                    if current - previous > OFFSET_JUMP_THRESHOLD_BYTES:
                        findings.append(f"large_offset_jump:{source}")

            prev_timestamp = agent.get("prev_heartbeat_timestamp")
            current_timestamp = agent.get("heartbeat_timestamp")
            if isinstance(prev_timestamp, datetime) and isinstance(current_timestamp, datetime) and current_timestamp < prev_timestamp:
                findings.append("timestamp_backward")

            if findings:
                await self.store.append_audit_event(
                    {
                        "actor_id": "system",
                        "actor_username": "system",
                        "actor_ip": "127.0.0.1",
                        "action": "agent.health_alert",
                        "target_type": "agent",
                        "target_id": agent.get("agent_id"),
                        "before": None,
                        "after": {"findings": findings},
                        "timestamp": now,
                    }
                )
