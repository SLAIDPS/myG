import sys
from pathlib import Path
import asyncio
import pytest
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from central.workers.rule_engine import RuleEngine

def now():
    return datetime.utcnow().isoformat()

def test_windows_failed_login_burst():
    engine = RuleEngine()
    base = {
        "log_type": "windows_event",
        "eventID": "4625",
        "ip": "1.2.3.4",
        "user": "alice",
        "timestamp": now(),
    }
    # Simulate 5 failed logins
    for i in range(5):
        result = engine.evaluate({**base, "timestamp": (datetime.utcnow() + timedelta(seconds=i)).isoformat()})
    match = result["rule_matches"][0]
    assert match["rule_id"] == "win_failed_login_burst"
    assert match["severity"] in ("medium", "high")
    assert match["log_type"] == "windows_event"

def test_windows_privilege_escalation():
    engine = RuleEngine()
    log = {
        "log_type": "windows_event",
        "eventID": "4672",
        "user": "bob",
        "timestamp": now(),
    }
    result = engine.evaluate(log)
    match = result["rule_matches"][0]
    assert match["rule_id"] == "win_privilege_escalation"
    assert match["severity"] == "high"

def test_linux_ssh_brute_force():
    engine = RuleEngine()
    base = {
        "log_type": "journal",
        "process": "sshd",
        "ip": "5.6.7.8",
        "status": "fail",
        "timestamp": now(),
    }
    for i in range(5):
        result = engine.evaluate({**base, "timestamp": (datetime.utcnow() + timedelta(seconds=i)).isoformat()})
    match = result["rule_matches"][0]
    assert match["rule_id"] == "linux_ssh_brute_force"
    assert match["severity"] == "high"

def test_linux_sudo_abuse():
    engine = RuleEngine()
    base = {
        "log_type": "journal",
        "raw_message": "sudo: authentication failure",
        "user": "eve",
        "status": "fail",
        "timestamp": now(),
    }
    for i in range(3):
        result = engine.evaluate({**base, "timestamp": (datetime.utcnow() + timedelta(seconds=i)).isoformat()})
    match = result["rule_matches"][0]
    assert match["rule_id"] == "linux_sudo_abuse"
    assert match["severity"] in ("medium", "high")

def test_benign_event():
    engine = RuleEngine()
    log = {"log_type": "windows_event", "eventID": "9999", "timestamp": now()}
    result = engine.evaluate(log)
    match = result["rule_matches"][0]
    assert match["rule_id"] == "benign_event"
    assert match["severity"] == "low"

def test_invalid_malformed_log():
    engine = RuleEngine()
    # Missing log_type, timestamp, etc.
    log = {"foo": "bar"}
    result = engine.evaluate(log)
    match = result["rule_matches"][0]
    assert match["rule_id"] == "benign_event"
    assert match["severity"] == "low"