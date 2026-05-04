import os
import json
import pytest
from pathlib import Path
import agent

def test_file_reader_first_boot_tail(tmp_path):
    log_file = tmp_path / "test.log"
    log_file.write_text("line1\nline2\nline3\nline4\n")
    
    config = {
        "startup_catchup_mode": "tail",
        "startup_tail_lines": 2,
        "max_startup_backfill_events": 100
    }
    
    reader = agent.FileLogReader(str(log_file), None, config)
    lines, state = reader.read_new_lines()
    assert lines == ["line3", "line4"]

def test_file_reader_capped_backfill(tmp_path):
    log_file = tmp_path / "test.log"
    log_file.write_text("line1\nline2\nline3\nline4\n")
    
    config = {
        "startup_catchup_mode": "from_start",
        "max_startup_backfill_events": 2
    }
    
    reader = agent.FileLogReader(str(log_file), None, config)
    lines, state = reader.read_new_lines()
    assert lines == ["line3", "line4"]

def test_file_reader_restart(tmp_path):
    log_file = tmp_path / "test.log"
    log_file.write_text("line1\nline2\nline3\nline4\n")
    
    config = {
        "startup_catchup_mode": "from_start",
        "max_startup_backfill_events": 100
    }
    
    # Simulate partial read
    reader1 = agent.FileLogReader(str(log_file), 0, config)
    lines1, state1 = reader1.read_new_lines()
    assert lines1 == ["line1", "line2", "line3", "line4"]
    
    # Dedup continuation
    log_file.write_text("line1\nline2\nline3\nline4\nline5\n")
    
    reader2 = agent.FileLogReader(str(log_file), state1, config)
    lines2, state2 = reader2.read_new_lines()
    assert lines2 == ["line5"]

def test_journal_reader_capped_backfill(monkeypatch):
    import subprocess
    
    class MockResult:
        stdout = '{"__CURSOR": "c1", "MESSAGE": "1"}\n{"__CURSOR": "c2", "MESSAGE": "2"}\n{"__CURSOR": "c3", "MESSAGE": "3"}'
    
    def mock_run(*args, **kwargs):
        return MockResult()
        
    monkeypatch.setattr(subprocess, "run", mock_run)
    
    config = {
        "startup_catchup_mode": "from_start",
        "max_startup_backfill_events": 2
    }
    
    reader = agent.JournalctlReader("", None, config)
    lines, cursor = reader.read_new_lines()
    assert len(lines) == 2
    assert "c2" in lines[0]
    assert cursor == "c3"

def test_journal_reader_restart(monkeypatch):
    import subprocess
    
    class MockResult:
        stdout = '{"__CURSOR": "c4", "MESSAGE": "4"}'
    
    def mock_run(*args, **kwargs):
        assert "--after-cursor" in args[0]
        assert "c3" in args[0]
        return MockResult()
        
    monkeypatch.setattr(subprocess, "run", mock_run)
    
    reader = agent.JournalctlReader("", "c3", {})
    lines, cursor = reader.read_new_lines()
    assert len(lines) == 1
    assert cursor == "c4"
