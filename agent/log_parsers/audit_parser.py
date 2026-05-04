from __future__ import annotations

import re
from datetime import datetime, timezone


AUDIT_MAIN_RE = re.compile(
    r"type=(?P<event_name>\w+)\s+msg=audit\((?P<ts>\d+(?:\.\d+)?):(?P<event_id>\d+)\):\s*(?P<body>.*)"
)
KV_RE = re.compile(r'(\w+)=(".*?"|\S+)')


def parse_audit_line(line: str) -> dict | None:
    match = AUDIT_MAIN_RE.search(line)
    if not match:
        return None

    body = match.group("body")
    fields = {key: value.strip('"') for key, value in KV_RE.findall(body)}
    timestamp = datetime.fromtimestamp(float(match.group("ts")), tz=timezone.utc).isoformat()

    return {
        "log_type": "audit",
        "timestamp": timestamp,
        "processID": _to_int(fields.get("pid")),
        "threadID": _to_int(fields.get("ppid")),
        "command": fields.get("comm"),
        "userID": fields.get("uid"),
        "hostName": fields.get("node"),
        "eventID": match.group("event_id"),
        "eventName": match.group("event_name"),
        "exitCode": _to_int(fields.get("exit")),
        "auid": fields.get("auid"),
        "ses": fields.get("ses"),
        "success": fields.get("success"),
        "raw_message": line.strip(),
    }


def _to_int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None
