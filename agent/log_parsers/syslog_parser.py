from __future__ import annotations

import re
from datetime import datetime


SYSLOG_RE = re.compile(
    r"^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
IP_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
PORT_RE = re.compile(r"port\s+(?P<port>\d+)")
MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}


def parse_syslog_line(line: str) -> dict | None:
    match = SYSLOG_RE.match(line.strip())
    if not match:
        return None
    message = match.group("message")
    severity = "warning" if any(token in message.lower() for token in ("failed", "error", "invalid")) else "info"
    event_type = "network" if "connect" in message.lower() or "port" in message.lower() else "system"
    ip_match = IP_RE.search(message)
    port_match = PORT_RE.search(message)
    return {
        "log_type": "syslog",
        "timestamp": _syslog_ts(match.group("month"), match.group("day"), match.group("time")),
        "host": match.group("host"),
        "process": match.group("proc"),
        "pid": int(match.group("pid")) if match.group("pid") else None,
        "message": message,
        "event_type": event_type,
        "severity": severity,
        "ip": ip_match.group(1) if ip_match else None,
        "port": int(port_match.group("port")) if port_match else None,
        "raw_message": line.strip(),
    }


def _syslog_ts(month: str, day: str, clock: str) -> str:
    current_year = datetime.now().year
    month_num = MONTHS.get(month.strip().lower()[:3])
    if month_num is None:
        return datetime.now().isoformat()
    try:
        hour, minute, second = (int(part) for part in clock.strip().split(":"))
        return datetime(current_year, month_num, int(day.strip()), hour, minute, second).isoformat()
    except Exception:
        return datetime.now().isoformat()
