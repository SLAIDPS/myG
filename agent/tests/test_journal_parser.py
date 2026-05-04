import pytest
from log_parsers.journal_parser import parse_journal_line

def test_parse_journal_valid_json():
    line = '{"__REALTIME_TIMESTAMP": "1619827200000000", "_HOSTNAME": "linux-host-01", "_SYSTEMD_UNIT": "sshd.service", "_PID": "1234", "PRIORITY": "6", "SYSLOG_FACILITY": "4", "MESSAGE": "Accepted publickey for root from 192.168.1.100 port 50000 ssh2"}'
    parsed = parse_journal_line(line)
    assert parsed is not None
    assert parsed["log_type"] == "journal"
    assert parsed["timestamp"] == "2021-05-01T00:00:00+00:00"
    assert parsed["host"] == "linux-host-01"
    assert parsed["service"] == "sshd.service"
    assert parsed["pid"] == "1234"
    assert parsed["priority"] == "6"
    assert parsed["facility"] == "4"
    assert parsed["message"] == "Accepted publickey for root from 192.168.1.100 port 50000 ssh2"
    assert parsed["raw_message"] == line

def test_parse_journal_malformed_json():
    line = '{"_HOSTNAME": "linux-host-01", "_SYSTEMD'
    parsed = parse_journal_line(line)
    assert parsed is None

def test_parse_journal_empty_line():
    parsed = parse_journal_line("")
    assert parsed is None
