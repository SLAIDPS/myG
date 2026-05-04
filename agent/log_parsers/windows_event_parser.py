from __future__ import annotations

import json
from datetime import datetime, timezone


def parse_windows_event_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    timestamp = data.get("timestamp") or data.get("TimeCreated")
    if not timestamp:
        timestamp = datetime.now(timezone.utc).isoformat()

    return {
        "log_type": "windows_event",
        "timestamp": timestamp,
        "event_id": str(data.get("EventID", data.get("event_id", ""))),
        "channel": str(data.get("Channel", data.get("channel", ""))),
        "provider": str(data.get("ProviderName", data.get("provider", ""))),
        "level": str(data.get("Level", data.get("level", ""))),
        "computer": str(data.get("Computer", data.get("computer", ""))),
        "user": str(data.get("User", data.get("user", ""))),
        "message": str(data.get("Message", data.get("message", ""))),
        "raw_message": line,
    }
