from __future__ import annotations

import re
from datetime import datetime


WEB_RE = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<url>\S+)\s+\S+"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)\s+"(?P<referrer>[^"]*)"\s+"(?P<ua>[^"]*)"'
)


def parse_web_line(line: str) -> dict | None:
    match = WEB_RE.search(line.strip())
    if not match:
        return None
    timestamp = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z").isoformat()
    raw_bytes = match.group("bytes")
    return {
        "log_type": "web",
        "timestamp": timestamp,
        "ip": match.group("ip"),
        "method": match.group("method"),
        "url": match.group("url"),
        "status": int(match.group("status")),
        "userAgent": match.group("ua"),
        "referrer": match.group("referrer") or None,
        "bytes": int(raw_bytes) if raw_bytes.isdigit() else 0,
        "raw_message": line.strip(),
    }
