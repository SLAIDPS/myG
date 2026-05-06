from __future__ import annotations

from datetime import UTC, datetime

from central.workers.rule_engine import RuleEngine


def _now() -> str:
    return datetime.now(UTC).isoformat()


def test_web_rules_decode_url_encoded_sqli() -> None:
    engine = RuleEngine()
    result = engine.evaluate(
        {
            "log_type": "web",
            "timestamp": _now(),
            "url": "/index.php?id=1%20UNION%20SELECT%20password%20FROM%20users",
            "userAgent": "curl/8.0",
        }
    )
    assert any(match.get("rule_name") == "sql_injection" for match in result["rule_matches"])


def test_syslog_resource_exhaustion_is_not_benign() -> None:
    engine = RuleEngine()
    result = engine.evaluate(
        {
            "log_type": "syslog",
            "timestamp": _now(),
            "message": "possible overload detected, out of memory while processing worker queue",
        }
    )
    assert any(match.get("rule_name") == "resource_exhaustion" for match in result["rule_matches"])


def test_successful_sudo_session_is_not_privilege_escalation() -> None:
    engine = RuleEngine()
    result = engine.evaluate(
        {
            "log_type": "auth",
            "timestamp": _now(),
            "event": "sudo",
            "user": "analyst",
            "status": "success",
            "raw_message": "sudo: pam_unix(sudo:session): session opened for user analyst by analyst(uid=1001)",
        }
    )
    assert not any(match.get("rule_name") == "privilege_escalation" for match in result["rule_matches"])
