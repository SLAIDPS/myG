from __future__ import annotations


EVENT_PROFILES = {
    "SSH Brute Force": {
        "severity": "high",
        "attack_tactic": "Credential Access",
        "attack_technique": "T1110 Brute Force",
        "default_confidence": 0.9,
    },
    "Login Brute Force": {
        "severity": "high",
        "attack_tactic": "Credential Access",
        "attack_technique": "T1110 Brute Force",
        "default_confidence": 0.88,
    },
    "Privilege Escalation Attempt": {
        "severity": "critical",
        "attack_tactic": "Privilege Escalation",
        "attack_technique": "T1068 Exploitation for Privilege Escalation",
        "default_confidence": 0.92,
    },
    "SQL Injection": {
        "severity": "critical",
        "attack_tactic": "Initial Access",
        "attack_technique": "T1190 Exploit Public-Facing Application",
        "default_confidence": 0.96,
    },
    "XSS Attempt": {
        "severity": "medium",
        "attack_tactic": "Initial Access",
        "attack_technique": "T1190 Exploit Public-Facing Application",
        "default_confidence": 0.76,
    },
    "Directory Traversal": {
        "severity": "high",
        "attack_tactic": "Initial Access",
        "attack_technique": "T1190 Exploit Public-Facing Application",
        "default_confidence": 0.85,
    },
    "Command Injection": {
        "severity": "critical",
        "attack_tactic": "Execution",
        "attack_technique": "T1059 Command and Scripting Interpreter",
        "default_confidence": 0.95,
    },
    "Reverse Shell": {
        "severity": "critical",
        "attack_tactic": "Command and Control",
        "attack_technique": "T1071 Application Layer Protocol",
        "default_confidence": 0.96,
    },
    "Exploit Attempt": {
        "severity": "critical",
        "attack_tactic": "Execution",
        "attack_technique": "T1203 Exploitation for Client Execution",
        "default_confidence": 0.91,
    },
    "Malware C2": {
        "severity": "critical",
        "attack_tactic": "Command and Control",
        "attack_technique": "T1071 Application Layer Protocol",
        "default_confidence": 0.97,
    },
    "SYN Flood": {
        "severity": "high",
        "attack_tactic": "Impact",
        "attack_technique": "T1498 Network Denial of Service",
        "default_confidence": 0.83,
    },
    "Service Crash": {
        "severity": "medium",
        "attack_tactic": "Impact",
        "attack_technique": "T1489 Service Stop",
        "default_confidence": 0.62,
    },
    "Webshell Activity": {
        "severity": "critical",
        "attack_tactic": "Persistence",
        "attack_technique": "T1505.003 Web Shell",
        "default_confidence": 0.95,
    },
    "PowerShell Abuse": {
        "severity": "critical",
        "attack_tactic": "Execution",
        "attack_technique": "T1059.001 PowerShell",
        "default_confidence": 0.94,
    },
    "Credential Dumping Attempt": {
        "severity": "critical",
        "attack_tactic": "Credential Access",
        "attack_technique": "T1003 OS Credential Dumping",
        "default_confidence": 0.97,
    },
    "Ransomware Activity": {
        "severity": "critical",
        "attack_tactic": "Impact",
        "attack_technique": "T1486 Data Encrypted for Impact",
        "default_confidence": 0.97,
    },
}


def _severity_from_score(score: float) -> str:
    if score >= 0.93:
        return "critical"
    if score >= 0.8:
        return "high"
    if score >= 0.55:
        return "medium"
    return "low"


def _confidence(rule_triggered: bool, correlation_reason: str, ml_score: float, final_score: float, base_confidence: float) -> float:
    confidence = max(base_confidence, min(final_score + 0.05, 0.99))
    if rule_triggered:
        confidence = max(confidence, 0.84)
    if correlation_reason != "clean":
        confidence = max(confidence, 0.9)
    if ml_score >= 0.8:
        confidence = max(confidence, 0.8)
    return round(min(confidence, 0.99), 3)


def _detection_source(rule_triggered: bool, correlation_reason: str, ml_score: float) -> str:
    sources = []
    if rule_triggered:
        sources.append("rule")
    if correlation_reason != "clean":
        sources.append("correlation")
    if ml_score >= 0.65 and not (rule_triggered and correlation_reason != "clean"):
        sources.append("anomaly")
    if not sources:
        return "baseline"
    if len(sources) == 1:
        return sources[0]
    return "+".join(sources)


def build_detection_profile(
    *,
    event: str,
    final_score: float,
    status: str,
    rule_triggered: bool,
    correlation_reason: str,
    ml_score: float,
) -> dict[str, str | float | None]:
    profile = EVENT_PROFILES.get(event, {})
    severity = profile.get("severity") if status == "Attack" else _severity_from_score(final_score)
    confidence = _confidence(
        rule_triggered=rule_triggered,
        correlation_reason=correlation_reason,
        ml_score=ml_score,
        final_score=final_score,
        base_confidence=float(profile.get("default_confidence", 0.45)),
    )
    return {
        "severity": severity or _severity_from_score(final_score),
        "confidence": confidence,
        "attack_tactic": profile.get("attack_tactic"),
        "attack_technique": profile.get("attack_technique"),
        "detection_source": _detection_source(rule_triggered, correlation_reason, ml_score),
    }
