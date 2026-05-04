# ─────────────────────────────────────────────
#  SLAID — Rule Engine (signature-based detection)
# ─────────────────────────────────────────────
"""
A fast, deterministic layer that runs BEFORE the ML agent.
Rules are cheap and catch obvious/known attack patterns instantly.
Returns a tuple: (is_attack: bool, reason: str, score_bump: float)
"""

import re
from config import MALICIOUS_PORTS, DOS_RATE_THRESHOLD


# ── Known attack signatures ────────────────────
_SQL_PATTERNS = [
    r"(?i)(select\s.+from|union\s+select|insert\s+into|drop\s+table|'--)",
    r"(?i)(or\s+1\s*=\s*1|and\s+1\s*=\s*1)",
]

_XSS_PATTERNS = [
    r"(?i)(<script|javascript:|onerror=|onload=)",
]

_SHELL_PATTERNS = [
    r"(?i)(\/bin\/bash|\/bin\/sh|cmd\.exe|powershell)",
    r"(?i)(wget\s|curl\s|nc\s+-[le])",
]

_SCAN_EVENTS = {"Port Scan", "SYN Flood", "ACK Scan", "XMAS Scan", "NULL Scan", "FIN Scan"}
_EXPLOIT_EVENTS = {
    "Exploit Attempt",
    "Buffer Overflow",
    "RCE Attempt",
    "Shellcode Injection",
    "Directory Traversal",
    "Command Injection",
    "Privilege Escalation Attempt",
    "XSS Attempt",
}
_BRUTE_EVENTS = {"SSH Brute Force", "RDP Brute Force", "FTP Brute Force", "Login Brute Force"}
_MALWARE_EVENTS = {"Malware C2", "Reverse Shell", "Beacon", "Data Exfiltration"}


class RuleEngine:
    """
    Applies hard-coded security rules to a single network event dict.

    Input dict fields:
        ip, event, protocol, dest_port, pkt_size, pkt_rate (pkts/sec)

    Returns:
        dict with keys:
          - triggered (bool)
          - reason (str)
          - score_bump (float 0–1)  — added on top of ML score
    """

    def __init__(self):
        self.total_evaluated = 0

    def evaluate(self, event: dict) -> dict:
        self.total_evaluated += 1
        port    = event.get("dest_port", 0) or 0
        evt_str = event.get("event", "")
        proto   = event.get("protocol", "")
        rate    = event.get("pkt_rate", 0) or 0
        payload = event.get("payload", "")

        reasons   = []
        score_bump = 0.0

        # ── Rule 1: Malicious destination port ────
        if port in MALICIOUS_PORTS:
            reasons.append(f"Malicious port {port}")
            score_bump = max(score_bump, 0.55)

        # ── Rule 2: Known bad event category ──────
        if evt_str in _SCAN_EVENTS:
            reasons.append("Network scan detected")
            score_bump = max(score_bump, 0.45)

        if evt_str in _EXPLOIT_EVENTS:
            reasons.append("Exploit attempt")
            score_bump = max(score_bump, 0.80)

        if evt_str in _BRUTE_EVENTS:
            reasons.append("Brute-force attack")
            score_bump = max(score_bump, 0.70)

        if evt_str in _MALWARE_EVENTS:
            reasons.append("Malware / C2 activity")
            score_bump = max(score_bump, 0.90)

        # ── Rule 3: DoS rate ──────────────────────
        if rate >= DOS_RATE_THRESHOLD:
            reasons.append(f"DoS rate {rate}/s exceeds threshold")
            score_bump = max(score_bump, 0.75)

        # ── Rule 4: Payload signature matching ────
        for pat in _SQL_PATTERNS:
            if re.search(pat, payload):
                reasons.append("SQL injection pattern")
                score_bump = max(score_bump, 0.85)
                break

        for pat in _XSS_PATTERNS:
            if re.search(pat, payload):
                reasons.append("XSS pattern")
                score_bump = max(score_bump, 0.75)
                break

        for pat in _SHELL_PATTERNS:
            if re.search(pat, payload):
                reasons.append("Shell command pattern")
                score_bump = max(score_bump, 0.88)
                break

        return {
            "triggered":  len(reasons) > 0,
            "reason":     "; ".join(reasons) if reasons else "clean",
            "score_bump": min(score_bump, 1.0),
        }
