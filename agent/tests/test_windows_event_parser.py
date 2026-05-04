import pytest
from log_parsers.windows_event_parser import parse_windows_event_line

def test_parse_windows_event_valid_json():
    line = '{"EventID": 4625, "Channel": "Security", "ProviderName": "Microsoft-Windows-Security-Auditing", "Level": "0", "Computer": "WIN-SERVER-01", "User": "Administrator", "Message": "An account failed to log on."}'
    parsed = parse_windows_event_line(line)
    assert parsed is not None
    assert parsed["log_type"] == "windows_event"
    assert parsed["event_id"] == "4625"
    assert parsed["channel"] == "Security"
    assert parsed["provider"] == "Microsoft-Windows-Security-Auditing"
    assert parsed["computer"] == "WIN-SERVER-01"
    assert parsed["message"] == "An account failed to log on."
    assert parsed["raw_message"] == line

def test_parse_windows_event_malformed_json():
    line = '{"EventID": 4625, "Channel": "Security", "ProviderName": "Micro'
    parsed = parse_windows_event_line(line)
    assert parsed is None

def test_parse_windows_event_empty_line():
    parsed = parse_windows_event_line("   ")
    assert parsed is None
