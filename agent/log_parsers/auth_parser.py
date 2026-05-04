from __future__ import annotations

import re
from datetime import datetime


AUTH_RE = re.compile(
    r"^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<message>.*)$"
)
IP_RE = re.compile(r"from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)")
PORT_RE = re.compile(r"port\s+(?P<port>\d+)")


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
    if "for " in message:
        user = message.split("for ", 1)[1].split(" ", 1)[0]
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
    m = month[:3].capitalize()
    try:
        return datetime.strptime(f"{current_year} {m} {day.strip()} {clock.strip()}", "%Y %b %d %H:%M:%S").isoformat()
    except Exception:
        return datetime.now().isoformat()
