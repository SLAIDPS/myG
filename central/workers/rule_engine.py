from __future__ import annotations

import logging
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote_plus

from central.workers.threat_score import calculate_threat_score, threat_label

log = logging.getLogger("slaid.central.rule_engine")


class RuleEngine:
    def __init__(self, stats: dict[str, float] | None = None) -> None:
        self.failed_auth = defaultdict(deque)
        self.host_auth_failures = defaultdict(deque)
        self.port_scan = defaultdict(deque)
        self.stats = stats or {"attack_thresh": 0.063477}
        self.sql_patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in (r"union\s+select", r"or\s+1\s*=\s*1", r"'", r"--", r"drop\s+table", r"sleep\s*\(")
        ]
        self.xss_patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in (r"<script", r"javascript:", r"onerror\s*=", r"<img", r"onload\s*=")
        ]
        self.traversal_patterns = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in (r"\.\./", r"etc/passwd", r"etc/shadow")
        ]
        self.suspicious_agents = re.compile(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster", re.IGNORECASE)

    def evaluate(self, event: dict[str, Any]) -> dict[str, Any]:
        matches: list[dict[str, Any]] = []
        log_type = event.get("log_type")
        timestamp = self._parse_ts(event.get("timestamp"))
        log.debug("Evaluating log %s with fields: %s", event.get("log_type"), list(event.keys()))

        try:
            if log_type == "auth":
                matches.extend(self._auth_rules(event, timestamp))
            elif log_type == "web":
                matches.extend(self._web_rules(event))
            elif log_type == "syslog":
                matches.extend(self._syslog_rules(event, timestamp))
            elif log_type == "windows_event":
                matches.extend(self._windows_event_rules(event, timestamp))
            elif log_type == "journal":
                matches.extend(self._journal_rules(event, timestamp))
        except Exception:
            log.exception("Rule evaluation error for log_type %s", log_type)
            matches = []

        if not matches:
            # Benign event output
            matches.append({
                "rule_id": "benign_event",
                "rule_name": "benign_event",
                "log_type": log_type,
                "severity": "low",
                "confidence": 0.0,
                "description": "No detection rule matched.",
                "timestamp": event.get("timestamp"),
                "source": "rule_engine"
            })

        threat_score = calculate_threat_score(0.0, 0.0, matches, self.stats)
        return {
            "rule_matches": matches,
            "threat_score": threat_score,
            "threat_label": threat_label(threat_score),
        }

    def _windows_event_rules(self, log: dict[str, Any], timestamp: datetime) -> list[dict[str, Any]]:
        matches = []
        # 1. Failed login bursts (Event ID 4625)
        if str(log.get("eventID")) == "4625":
            ip = log.get("ip") or log.get("source_ip")
            user = log.get("user") or log.get("userName")
            window = self.failed_auth[(ip, user)]
            self._push_window(window, timestamp, 60)
            count = len(window)
            if count >= 5:
                confidence = min(1.0, 0.5 + 0.1 * (count - 5))
                matches.append({
                    "rule_id": "win_failed_login_burst",
                    "rule_name": "win_failed_login_burst",
                    "log_type": "windows_event",
                    "severity": "high" if count >= 10 else "medium",
                    "confidence": round(confidence, 2),
                    "description": f"{count} failed logins for user {user} from IP {ip} in 60s (EventID 4625)",
                    "timestamp": log.get("timestamp"),
                    "source": "rule_engine"
                })
        # 2. Privilege escalation indicators (Event IDs 4672, 4670)
        if str(log.get("eventID")) in {"4672", "4670"}:
            user = log.get("user") or log.get("userName")
            matches.append({
                "rule_id": "win_privilege_escalation",
                "rule_name": "win_privilege_escalation",
                "log_type": "windows_event",
                "severity": "high",
                "confidence": 0.9,
                "description": f"Admin privilege assigned to user {user} (EventID {log.get('eventID')})",
                "timestamp": log.get("timestamp"),
                "source": "rule_engine"
            })
        # 3. Suspicious service/task creation (Event IDs 4697, 7045)
        if str(log.get("eventID")) in {"4697", "7045"}:
            svc = log.get("serviceName") or log.get("taskName")
            matches.append({
                "rule_id": "win_suspicious_service_task",
                "rule_name": "win_suspicious_service_task",
                "log_type": "windows_event",
                "severity": "medium",
                "confidence": 0.8,
                "description": f"New service or scheduled task created: {svc} (EventID {log.get('eventID')})",
                "timestamp": log.get("timestamp"),
                "source": "rule_engine"
            })
        return matches

    def _journal_rules(self, log: dict[str, Any], timestamp: datetime) -> list[dict[str, Any]]:
        matches = []
        # 1. sudo abuse detection
        if "sudo" in (log.get("raw_message") or "").lower():
            user = log.get("user") or log.get("userName")
            status = (log.get("status") or "").lower()
            window = self.failed_auth[(user, "sudo")]
            self._push_window(window, timestamp, 60)
            count = len(window)
            if "fail" in status and count >= 3:
                confidence = min(1.0, 0.6 + 0.1 * (count - 3))
                matches.append({
                    "rule_id": "linux_sudo_abuse",
                    "rule_name": "linux_sudo_abuse",
                    "log_type": "journal",
                    "severity": "high" if count >= 6 else "medium",
                    "confidence": round(confidence, 2),
                    "description": f"{count} failed sudo attempts for user {user} in 60s",
                    "timestamp": log.get("timestamp"),
                    "source": "rule_engine"
                })
        # 2. brute force SSH indicators
        if "sshd" in (log.get("process") or "") or "sshd" in (log.get("raw_message") or ""):
            ip = log.get("ip")
            status = (log.get("status") or "").lower()
            window = self.failed_auth[(ip, "sshd")]
            self._push_window(window, timestamp, 60)
            count = len(window)
            if "fail" in status and count >= 5:
                confidence = min(1.0, 0.7 + 0.05 * (count - 5))
                matches.append({
                    "rule_id": "linux_ssh_brute_force",
                    "rule_name": "linux_ssh_brute_force",
                    "log_type": "journal",
                    "severity": "high",
                    "confidence": round(confidence, 2),
                    "description": f"{count} failed SSH logins from IP {ip} in 60s",
                    "timestamp": log.get("timestamp"),
                    "source": "rule_engine",
                    "recommended_action": "block_ip"
                })
        # 3. service anomalies
        if any(word in (log.get("raw_message") or "").lower() for word in ["service crashed", "service failed", "service restart"]):
            svc = log.get("service") or log.get("process")
            matches.append({
                "rule_id": "linux_service_anomaly",
                "rule_name": "linux_service_anomaly",
                "log_type": "journal",
                "severity": "medium",
                "confidence": 0.8,
                "description": f"Service anomaly detected: {svc}",
                "timestamp": log.get("timestamp"),
                "source": "rule_engine"
            })
        return matches

    def _auth_rules(self, log: dict[str, Any], timestamp: datetime) -> list[dict[str, Any]]:
        matches = []
        ip = log.get("ip")
        status = (log.get("status") or "").lower()
        event = (log.get("event") or "").lower()
        user = (log.get("user") or "").lower()
        raw_message = (log.get("raw_message") or "").lower()
        host = log.get("verified_agent_id") or log.get("host")

        if ip and "fail" in status:
            window = self.failed_auth[ip]
            self._push_window(window, timestamp, 60)
            if len(window) >= 5:
                matches.append(self._match("ssh_brute_force", "high", "5+ failed SSH logins from the same IP within 60 seconds", "block_ip"))

        if host and "fail" in status:
            window = self.host_auth_failures[host]
            self._push_window(window, timestamp, 300)
            if len(window) >= 10:
                matches.append(self._match("auth_failure_spike", "medium", "10+ failed auth events from the same host within 5 minutes", "alert"))

        if (
            any(token in event for token in ("sudo", "su"))
            and "fail" in status
            and user
            and user not in {"root", "admin"}
            and any(token in raw_message for token in ("authentication failure", "failed", "incorrect password", "not in sudoers"))
        ):
            matches.append(self._match("privilege_escalation", "critical", "Unauthorized sudo/su activity by a non-admin account", "alert_admin"))

        return matches

    def _web_rules(self, log: dict[str, Any]) -> list[dict[str, Any]]:
        matches = []
        url = log.get("url") or ""
        decoded_url = unquote_plus(url)
        user_agent = log.get("userAgent") or ""
        ip = log.get("ip")
        port = log.get("port")

        if any(pattern.search(decoded_url) for pattern in self.sql_patterns):
            matches.append(self._match("sql_injection", "critical", "Web request matched SQL injection indicators", "block_ip"))
        if any(pattern.search(decoded_url) for pattern in self.xss_patterns):
            matches.append(self._match("xss_attempt", "high", "Web request matched XSS indicators", "alert"))
        if any(pattern.search(decoded_url) for pattern in self.traversal_patterns):
            matches.append(self._match("directory_traversal", "critical", "Web request matched directory traversal indicators", "block_ip"))
        if self.suspicious_agents.search(user_agent):
            matches.append(self._match("suspicious_user_agent", "high", "Known offensive security tool user-agent observed", "alert"))

        if ip and port:
            window = self.port_scan[ip]
            self._push_window(window, datetime.utcnow(), 30, value=port)
            if len({entry[1] for entry in window}) >= 10:
                matches.append(self._match("port_scanning", "high", "10+ distinct ports hit from the same IP within 30 seconds", "alert"))

        return matches

    def _syslog_rules(self, log: dict[str, Any], timestamp: datetime) -> list[dict[str, Any]]:
        matches = []
        message = (log.get("message") or "").lower()
        ip = log.get("ip")
        port = log.get("port")

        if any(token in message for token in ("out of memory", "oom", "possible overload detected")):
            matches.append(
                self._match(
                    "resource_exhaustion",
                    "high",
                    "System resource exhaustion indicators observed in syslog",
                    "alert",
                )
            )

        if any(token in message for token in ("entered failed state", "service failed", "segfault", "panic")):
            matches.append(
                self._match(
                    "service_failure",
                    "medium",
                    "Service failure indicators observed in syslog",
                    "alert",
                )
            )

        if ip and port:
            window = self.port_scan[ip]
            self._push_window(window, timestamp, 30, value=port)
            if len({entry[1] for entry in window}) >= 10:
                matches.append(self._match("port_scanning", "high", "10+ distinct port connections from the same IP within 30 seconds", "alert"))
        return matches

    @staticmethod
    def _match(rule_name: str, severity: str, description: str, action: str) -> dict[str, Any]:
        return {
            "rule_id": rule_name,
            "rule_name": rule_name,
            "severity": severity,
            "description": description,
            "suggested_action": action,
        }

    @staticmethod
    def _parse_ts(value: str | None) -> datetime:
        if not value:
            return datetime.utcnow()
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return datetime.utcnow()

    @staticmethod
    def _push_window(window: deque, timestamp: datetime, seconds: int, value: Any | None = None) -> None:
        cutoff = timestamp - timedelta(seconds=seconds)
        while window and (window[0][0] if isinstance(window[0], tuple) else window[0]) < cutoff:
            window.popleft()
        if value is None:
            window.append(timestamp)
        else:
            window.append((timestamp, value))
