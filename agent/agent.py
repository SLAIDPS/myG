from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import time
import uuid
from typing import Any
from pathlib import Path

import yaml

from heartbeat import build_heartbeat
from log_parsers.audit_parser import parse_audit_line
from log_parsers.auth_parser import parse_auth_line
from log_parsers.syslog_parser import parse_syslog_line
from log_parsers.web_parser import parse_web_line
from log_parsers.windows_event_parser import parse_windows_event_line
from log_parsers.journal_parser import parse_journal_line
from sender import MTLSBatchSender

log = logging.getLogger("slaid.agent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

PARSERS = {
    "audit": parse_audit_line,
    "auth": parse_auth_line,
    "syslog": parse_syslog_line,
    "web": parse_web_line,
    "windows_event": parse_windows_event_line,
    "journal": parse_journal_line,
}
DEFAULT_STATE_PATH = "/state/state.json" if Path("/state").exists() else str(Path(__file__).with_name(".runtime").joinpath("state.json"))
STATE_PATH = Path(os.getenv("SLAID_STATE_PATH", DEFAULT_STATE_PATH))


class BaseReader:
    def read_new_lines(self) -> tuple[list[str], Any]:
        raise NotImplementedError

class FileLogReader(BaseReader):
    def __init__(self, path: str, state: int | None, config: dict):
        self.path = Path(path)
        self.offset = state
        self.config = config
        self.max_backfill = int(config.get("max_startup_backfill_events", 10000))
        self.is_first_run = (state is None)
        if self.is_first_run:
            self._initialize()

    def _initialize(self):
        if not self.path.exists():
            self.offset = 0
            return
        
        mode = self.config.get("startup_catchup_mode", "tail")
        size = self.path.stat().st_size
        
        if mode == "tail":
            lines_to_read = int(self.config.get("startup_tail_lines", 0))
            if lines_to_read <= 0:
                self.offset = size
            else:
                self.offset = self._find_offset_from_end(lines_to_read)
        elif mode == "since":
            self.offset = 0
        elif mode == "from_start":
            self.offset = 0
        else:
            self.offset = size

    def _find_offset_from_end(self, lines: int) -> int:
        try:
            with self.path.open("rb") as f:
                f.seek(0, os.SEEK_END)
                position = f.tell()
                lines_found = 0
                while position >= 0 and lines_found <= lines:
                    f.seek(position)
                    if f.read(1) == b'\n':
                        lines_found += 1
                    position -= 1
                return max(0, position + 2)
        except Exception:
            return 0

    def read_new_lines(self) -> tuple[list[str], int]:
        if not self.path.exists():
            return [], self.offset or 0
        with self.path.open("r", encoding="utf-8", errors="ignore") as handle:
            handle.seek(self.offset or 0)
            lines = [line.rstrip("\n") for line in handle.readlines() if line.strip()]
            self.offset = handle.tell()
            
            if self.is_first_run and len(lines) > self.max_backfill:
                lines = lines[-self.max_backfill:]
            self.is_first_run = False
            return lines, self.offset


class WindowsEventReader(FileLogReader):
    pass


class JournalctlReader(BaseReader):
    def __init__(self, path: str, state: str | None, config: dict):
        self.cursor = state
        self.config = config
        self.max_backfill = int(config.get("max_startup_backfill_events", 10000))
        self.is_first_run = (state is None)

    def read_new_lines(self) -> tuple[list[str], str | None]:
        cmd = ["journalctl", "-o", "json"]
        
        if self.cursor:
            cmd.extend(["--after-cursor", self.cursor])
        elif self.is_first_run:
            mode = self.config.get("startup_catchup_mode", "tail")
            if mode == "tail":
                lines = int(self.config.get("startup_tail_lines", 0))
                cmd.extend(["-n", str(lines)])
            elif mode == "since":
                seconds = int(self.config.get("startup_since_seconds", 3600))
                cmd.extend(["--since", f"-{seconds}s"])
            elif mode == "from_start":
                pass
                
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False)
            lines = [line for line in result.stdout.split("\n") if line.strip()]
        except Exception:
            lines = []
            
        if self.is_first_run and len(lines) > self.max_backfill:
            lines = lines[-self.max_backfill:]
            
        self.is_first_run = False
        
        if not lines:
            return [], self.cursor
            
        try:
            last_log = json.loads(lines[-1])
            new_cursor = last_log.get("__CURSOR", self.cursor)
        except Exception:
            new_cursor = self.cursor

        return lines, new_cursor


def load_config() -> dict:
    with Path(__file__).with_name("config.yaml").open("r", encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    config["agent_id"] = os.getenv("SLAID_AGENT_ID", config.get("agent_id"))
    config["display_name"] = os.getenv("SLAID_AGENT_DISPLAY_NAME", config.get("display_name"))
    config["campus"] = os.getenv("SLAID_AGENT_CAMPUS", config.get("campus"))
    config["role"] = os.getenv("SLAID_AGENT_ROLE", config.get("role"))
    config["batch_interval"] = float(os.getenv("SLAID_AGENT_BATCH_INTERVAL", str(config.get("batch_interval", 5))))
    config["heartbeat_interval"] = float(os.getenv("SLAID_AGENT_HEARTBEAT_INTERVAL", str(config.get("heartbeat_interval", 10))))
    config["hmac_secret"] = os.getenv("SLAID_HMAC_SECRET", config.get("hmac_secret"))
    config.setdefault("central", {})
    config["central"]["url"] = os.getenv("SLAID_CENTRAL_URL", config["central"].get("url"))
    config["central"]["ca_cert"] = os.getenv("SLAID_AGENT_CA_CERT", config["central"].get("ca_cert", ""))
    config["central"]["cert"] = os.getenv("SLAID_AGENT_CERT", config["central"].get("cert", ""))
    config["central"]["key"] = os.getenv("SLAID_AGENT_KEY", config["central"].get("key", ""))
    config.setdefault("sources", {})
    for log_type in ("audit", "auth", "syslog", "web", "windows_event", "journal"):
        env_name = f"SLAID_{log_type.upper()}_LOG"
        config["sources"][log_type] = os.getenv(env_name, config["sources"].get(log_type, ""))
    return config


def load_state() -> dict:
    if not STATE_PATH.exists():
        return {"log_offsets": {}, "last_batch_id": None, "last_heartbeat": None, "startup_time": time.time()}
    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    if not state.get("startup_time"):
        state["startup_time"] = time.time()
    return state


def save_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def verify_gpg_signature(agent_path: Path, signature_path: str, public_key_path: str) -> None:
    if not Path(signature_path).exists() or not Path(public_key_path).exists():
        return
    gpg_bin = shutil.which("gpg")
    if not gpg_bin:
        log.warning("gpg not found; skipping agent signature verification")
        return
    import_cmd = [gpg_bin, "--import", public_key_path]
    subprocess.run(import_cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    verify_cmd = [gpg_bin, "--verify", signature_path, str(agent_path)]
    result = subprocess.run(verify_cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError("GPG signature verification failed")


def main() -> None:
    config = load_config()
    verify_gpg_signature(Path(__file__), config.get("signature_file", ""), config.get("gpg_public_key", ""))
    state = load_state()
    startup_time = state.get("startup_time", time.time())
    from typing import Any
    readers: dict[str, BaseReader] = {}
    for log_type, path in (config.get("sources") or {}).items():
        if not path: continue
        state_val = state.get("log_offsets", {}).get(log_type)
        if log_type == "journal":
            readers[log_type] = JournalctlReader(path, state_val, config)
        elif log_type == "windows_event":
            readers[log_type] = WindowsEventReader(path, state_val, config)
        else:
            readers[log_type] = FileLogReader(path, state_val, config)
    sender = MTLSBatchSender(
        config["central"]["url"],
        config["central"]["ca_cert"],
        config["central"]["cert"],
        config["central"]["key"],
        config["hmac_secret"],
    )
    last_heartbeat_at = 0.0

    while True:
        batch_logs = []
        for log_type, reader in readers.items():
            lines, offset = reader.read_new_lines()
            state.setdefault("log_offsets", {})[log_type] = offset
            parser = PARSERS[log_type]
            for line in lines:
                parsed = parser(line)
                if parsed:
                    batch_logs.append(parsed)

        if batch_logs:
            batch_id = str(uuid.uuid4())
            payload = {
                "agent_id": config["agent_id"],
                "campus": config.get("campus"),
                "batch_id": batch_id,
                "logs": batch_logs,
            }
            try:
                sender.send_logs(payload)
                state["last_batch_id"] = batch_id
            except Exception:
                log.exception("Failed to send log batch (size=%d). Continuing.", len(batch_logs))

        now = time.time()
        if now - last_heartbeat_at >= float(config.get("heartbeat_interval", 10)):
            heartbeat_payload = build_heartbeat(config["agent_id"], state.get("log_offsets", {}), startup_time)
            try:
                sender.send_heartbeat(heartbeat_payload)
                state["last_heartbeat"] = heartbeat_payload["timestamp"]
            except Exception:
                log.exception("Failed to send heartbeat. Continuing.")
            last_heartbeat_at = now

        save_state(state)
        time.sleep(float(config.get("batch_interval", 5)))


if __name__ == "__main__":
    main()
