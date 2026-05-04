from __future__ import annotations

import json
from datetime import datetime, timezone


def parse_journal_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    timestamp = data.get("timestamp")
    if not timestamp:
        rt_ts = data.get("__REALTIME_TIMESTAMP")
        if rt_ts:
            try:
                timestamp = datetime.fromtimestamp(int(rt_ts) / 1000000.0, tz=timezone.utc).isoformat()
            except ValueError:
                pass
    if not timestamp:
        timestamp = datetime.now(timezone.utc).isoformat()

    return {
        "log_type": "journal",
        "timestamp": timestamp,
        "host": str(data.get("_HOSTNAME", data.get("host", ""))),
        "service": str(data.get("_SYSTEMD_UNIT", data.get("service", ""))),
        "pid": str(data.get("_PID", data.get("pid", ""))),
        "priority": str(data.get("PRIORITY", data.get("priority", ""))),
        "facility": str(data.get("SYSLOG_FACILITY", data.get("facility", ""))),
        "message": str(data.get("MESSAGE", data.get("message", ""))),
        "raw_message": line,
    }
