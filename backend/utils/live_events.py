from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from utils.time import utc_now

_event_loop: asyncio.AbstractEventLoop | None = None
_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
_KEEPALIVE_SECONDS = 15.0


def configure_event_loop(loop: asyncio.AbstractEventLoop | None) -> None:
    global _event_loop
    _event_loop = loop


def _build_message(event_type: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "type": event_type,
        "created_at": utc_now().isoformat(),
        "payload": payload or {},
    }


def _broadcast(message: dict[str, Any]) -> None:
    stale_queues: list[asyncio.Queue[dict[str, Any]]] = []
    for queue in list(_subscribers):
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                stale_queues.append(queue)
        except RuntimeError:
            stale_queues.append(queue)

    for queue in stale_queues:
        _subscribers.discard(queue)


def publish_event(event_type: str, payload: dict[str, Any] | None = None) -> None:
    loop = _event_loop
    if loop is None:
        return
    message = _build_message(event_type, payload)
    try:
        loop.call_soon_threadsafe(_broadcast, message)
    except RuntimeError:
        return


def publish_dashboard_refresh(source: str, **details: Any) -> None:
    payload = {"source": source, **details}
    publish_event("refresh", payload)


def register_stream() -> asyncio.Queue[dict[str, Any]]:
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
    _subscribers.add(queue)
    return queue


def unregister_stream(queue: asyncio.Queue[dict[str, Any]]) -> None:
    _subscribers.discard(queue)


async def stream_events() -> AsyncIterator[str]:
    queue = register_stream()
    try:
        ready_payload = json.dumps({"status": "connected"}, separators=(",", ":"))
        yield f"event: ready\ndata: {ready_payload}\n\n"
        while True:
            try:
                message = await asyncio.wait_for(queue.get(), timeout=_KEEPALIVE_SECONDS)
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
                continue

            data = json.dumps(message, separators=(",", ":"))
            yield f"event: refresh\ndata: {data}\n\n"
    finally:
        unregister_stream(queue)
