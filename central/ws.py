from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

log = logging.getLogger("slaid.central.ws")


class EventBus:
    """
    In-process pub/sub bus that streams JSON-encoded events over WebSocket.

    Published event types
    ---------------------
    log.stored          – a processed log was stored
    alert.created       – a new alert was generated
    alert.updated       – an existing alert was reviewed / changed
    stats.updated       – dashboard statistics refreshed
    traffic.tick        – rolling traffic snapshot (emitted every 5 s)
    command.created     – an IPS command was queued
    """

    TICK_INTERVAL = 5  # seconds between traffic.tick emissions

    def __init__(self) -> None:
        self.subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._tick_task: asyncio.Task | None = None
        self._store: Any = None  # injected after store is ready

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def attach_store(self, store: Any) -> None:
        """Attach the data store so the tick loop can query traffic stats."""
        self._store = store

    async def start_tick_loop(self) -> None:
        """Start a background task that emits traffic.tick every TICK_INTERVAL s."""
        if self._tick_task is None or self._tick_task.done():
            self._tick_task = asyncio.create_task(self._run_tick_loop())

    async def stop_tick_loop(self) -> None:
        if self._tick_task and not self._tick_task.done():
            self._tick_task.cancel()
            try:
                await self._tick_task
            except asyncio.CancelledError:
                pass

    # ------------------------------------------------------------------
    # Publishing
    # ------------------------------------------------------------------

    def publish(self, event_type: str, payload: dict[str, Any]) -> None:
        """Push an event to all live subscriber queues (non-blocking)."""
        enriched_payload = {
            "timestamp": datetime.now(UTC).isoformat(),
            **payload,
        }
        message = {"type": event_type, "payload": enriched_payload}
        stale: list[asyncio.Queue] = []
        for queue in list(self.subscribers):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                stale.append(queue)
        for queue in stale:
            log.warning("Dropped slow WebSocket subscriber – queue full")
            self.subscribers.discard(queue)

    # ------------------------------------------------------------------
    # Streaming
    # ------------------------------------------------------------------

    async def stream(self) -> AsyncIterator[str]:
        """Yield JSON strings for a WebSocket client.  Handles backpressure."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)
        self.subscribers.add(queue)
        try:
            # Send initial ready handshake
            yield json.dumps({"type": "ready", "payload": {"timestamp": datetime.now(UTC).isoformat()}})
            while True:
                message = await queue.get()
                yield json.dumps(message, default=str)
        finally:
            self.subscribers.discard(queue)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _run_tick_loop(self) -> None:
        """Emit traffic.tick at regular intervals."""
        while True:
            try:
                await asyncio.sleep(self.TICK_INTERVAL)
                if self._store is not None and self.subscribers:
                    stats = await self._store.get_stats()
                    traffic = stats.get("traffic", [])
                    total_logs = stats.get("total_logs", 0)
                    
                    # Calculate approximate events/sec since last tick
                    if hasattr(self, "_last_total_logs"):
                        rate = (total_logs - self._last_total_logs) / self.TICK_INTERVAL
                    else:
                        rate = 0.0
                    self._last_total_logs = total_logs

                    self.publish("traffic.tick", {
                        "traffic": traffic,
                        "rate": round(rate, 2),
                        "total_logs": total_logs
                    })
            except asyncio.CancelledError:
                break
            except Exception:
                log.exception("traffic.tick loop error – continuing")
