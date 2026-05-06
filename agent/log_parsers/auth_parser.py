from __future__ import annotations

import re
from datetime import datetime


AUTH_RE = re.compile(
    r"^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<message>.*)$"
)
IP_RE = re.compile(r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)")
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
USER_PATTERNS = [
    re.compile(r"session opened for user (?P<user>\S+)", re.IGNORECASE),
    re.compile(r"failed password for invalid user (?P<user>\S+)", re.IGNORECASE),
    re.compile(r"failed password for (?P<user>\S+)", re.IGNORECASE),
    re.compile(r"accepted password for (?P<user>\S+)", re.IGNORECASE),
]


def parse_auth_line(line: str) -> dict | None:
    l = line.strip()
    if not l:
        return None
    match = AUTH_RE.match(l)
    if not match:
        # print(f"DEBUG: Auth regex match failed for line: {l}")
        return None
    message = match.group("message")
    ip_match = IP_RE.search(message)
    port_match = PORT_RE.search(message)
    lowered = message.lower()
    status = "failed" if "fail" in lowered or "invalid" in lowered else "success"
    event = "sudo" if "sudo" in lowered else "su" if " su " in f" {lowered} " else "ssh_auth"
    user = None
    for pattern in USER_PATTERNS:
        user_match = pattern.search(message)
        if user_match:
            user = user_match.group("user")
            break
    return {
        "log_type": "auth",
        "timestamp": _syslog_ts(match.group("month"), match.group("day"), match.group("time")),
        "event": event,
        "user": user,
        "ip": ip_match.group("ip") if ip_match else None,
        "port": int(port_match.group("port")) if port_match else None,
        "status": status,
        "raw_message": l,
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
