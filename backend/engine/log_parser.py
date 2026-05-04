# ─────────────────────────────────────────────
#  SLAID — Source-Specific Log Parser
# ─────────────────────────────────────────────

from __future__ import annotations

import re
from urllib.parse import unquote_plus


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
WEB_REQUEST_RE = re.compile(r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^"\s]+)')


def normalise_log(item: dict, host: str) -> dict:
    content = item.get("content", "")
    log_type = (item.get("log_type") or "generic").lower()

    base = {
        "ip": item.get("ip") or _extract_ip(content),
        "host": host,
        "source": item.get("source"),
        "timestamp": item.get("timestamp"),
        "log_type": log_type,
        "event": f"{log_type} event",
        "protocol": "TCP",
        "dest_port": 0,
        "pkt_size": len(content),
        "pkt_rate": 3.0,
        "payload": content,
        "campus_id": item.get("campus_id"),
        "site_id": item.get("site_id"),
        "host_id": item.get("host_id"),
        "collector_id": item.get("collector_id"),
        "os_type": item.get("os_type"),
        "sequence": item.get("sequence"),
        "checkpoint": item.get("checkpoint"),
        "archive_id": item.get("archive_id"),
    }

    if log_type.startswith("windows_"):
        parser = _parse_windows_log
    else:
        parser = {
        "auth": _parse_auth_log,
        "web": _parse_web_log,
        "syslog": _parse_syslog_log,
        "audit": _parse_audit_log,
        }.get(log_type, _parse_generic_log)

    return parser(base, content)


def _extract_ip(content: str) -> str:
    match = IPV4_RE.search(content)
    return match.group(0) if match else "unknown"


def _parse_auth_log(base: dict, content: str) -> dict:
    lowered = content.lower()
    if "failed password" in lowered or "authentication failure" in lowered or "invalid user" in lowered:
        base["event"] = "SSH Brute Force"
        base["dest_port"] = 22
        base["pkt_rate"] = 95.0
    elif "accepted password" in lowered or "session opened for user" in lowered:
        base["event"] = "Login Brute Force" if "sudo" in lowered and "root" in lowered else "Auth Success"
        base["dest_port"] = 22 if "sshd" in lowered else 0
        base["pkt_rate"] = 8.0
    elif "sudo" in lowered or "session opened for user root" in lowered:
        base["event"] = "Privilege Escalation Attempt"
        base["dest_port"] = 0
        base["pkt_rate"] = 12.0
    else:
        base["event"] = "Auth Log Activity"
        base["pkt_rate"] = 5.0
    return base


def _parse_web_log(base: dict, content: str) -> dict:
    path_match = WEB_REQUEST_RE.search(content)
    request_path = unquote_plus(path_match.group(1)) if path_match else ""
    decoded_content = content
    if path_match:
        decoded_content = content.replace(path_match.group(1), request_path, 1)
    lowered = decoded_content.lower()

    base["protocol"] = "HTTP"
    base["dest_port"] = 80
    base["payload"] = decoded_content

    if any(term in lowered for term in ["union select", "drop table", "' or 1=1", " or 1=1", "sleep(", "information_schema"]):
        base["event"] = "SQL Injection"
        base["pkt_rate"] = 20.0
    elif any(term in lowered for term in ["<script", "javascript:", "onerror=", "onload="]):
        base["event"] = "XSS Attempt"
        base["pkt_rate"] = 18.0
    elif "../" in request_path or "%2e%2e" in lowered or "/etc/passwd" in lowered:
        base["event"] = "Directory Traversal"
        base["pkt_rate"] = 16.0
    elif any(term in lowered for term in [";wget", ";curl", "|bash", "/bin/sh", "/bin/bash", "cmd=", "exec="]):
        base["event"] = "Command Injection"
        base["pkt_rate"] = 22.0
    else:
        base["event"] = "Web Log Activity"
        base["pkt_rate"] = 6.0
    return base


def _parse_syslog_log(base: dict, content: str) -> dict:
    lowered = content.lower()
    base["protocol"] = "SYSLOG"

    if any(term in lowered for term in ["out of memory", "oom-killer", "too many open files", "overload"]):
        base["event"] = "SYN Flood"
        base["pkt_rate"] = 88.0
    elif any(term in lowered for term in ["segfault", "entered failed state", "crash", "panic"]):
        base["event"] = "Service Crash"
        base["pkt_rate"] = 40.0
    elif any(term in lowered for term in ["denied", "refused", "blocked"]):
        base["event"] = "System Denial Event"
        base["pkt_rate"] = 18.0
    else:
        base["event"] = "System Log Activity"
        base["pkt_rate"] = 4.0
    return base


def _parse_audit_log(base: dict, content: str) -> dict:
    lowered = content.lower()
    base["protocol"] = "AUDIT"

    if any(term in lowered for term in ["nc -e", "/bin/bash", "execve", "connect", "socket"]):
        base["event"] = "Reverse Shell"
        base["dest_port"] = 4444
        base["pkt_rate"] = 20.0
    elif any(term in lowered for term in ["setuid", "setgid", "cap_setuid", "cap_setgid"]):
        base["event"] = "Privilege Escalation Attempt"
        base["pkt_rate"] = 14.0
    elif any(term in lowered for term in ["chmod 777", "insmod", "modprobe", "ptrace"]):
        base["event"] = "Exploit Attempt"
        base["pkt_rate"] = 18.0
    else:
        base["event"] = "Audit Log Activity"
        base["pkt_rate"] = 7.0
    return base


def _parse_generic_log(base: dict, content: str) -> dict:
    lowered = content.lower()
    if "error" in lowered or "failed" in lowered:
        base["event"] = "Generic Failure Event"
        base["pkt_rate"] = 7.0
    else:
        base["event"] = "Generic Log Activity"
        base["pkt_rate"] = 2.0
    return base


def _parse_windows_log(base: dict, content: str) -> dict:
    lowered = content.lower()
    log_type = (base.get("log_type") or "").lower()
    base["protocol"] = "WINLOG"

    if "defender" in log_type or "malware" in lowered or "trojan" in lowered:
        base["event"] = "Malware C2"
        base["pkt_rate"] = 14.0
    elif any(term in lowered for term in ["encodedcommand", "invoke-expression", "downloadstring", "iex "]):
        base["event"] = "Exploit Attempt"
        base["pkt_rate"] = 18.0
    elif "sysmon" in log_type and any(term in lowered for term in ["cmd.exe", "powershell.exe", "rundll32", "regsvr32", "wscript", "cscript"]):
        base["event"] = "Command Injection"
        base["pkt_rate"] = 15.0
    elif any(term in lowered for term in ["4625", "logon failure", "failed logon", "account failed to log on"]):
        base["event"] = "Login Brute Force"
        base["pkt_rate"] = 70.0
        base["dest_port"] = 3389 if "rdp" in lowered or "remote desktop" in lowered else 0
    elif any(term in lowered for term in ["4672", "special privileges", "se_debug", "se_take_ownership"]):
        base["event"] = "Privilege Escalation Attempt"
        base["pkt_rate"] = 12.0
    elif any(term in lowered for term in ["service terminated unexpectedly", "bugcheck", "fault bucket", "appcrash"]):
        base["event"] = "Service Crash"
        base["pkt_rate"] = 20.0
    else:
        base["event"] = "Windows Log Activity"
        base["pkt_rate"] = 5.0
    return base
