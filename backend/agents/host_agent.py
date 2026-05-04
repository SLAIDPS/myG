"""
Small-scale SLAID host agent.

Runs on a monitored host, tails a few local logs, forwards raw lines to the
backend, polls queued commands, and reports execution results.

By default the agent runs in safe demo mode:
  - it does not execute destructive commands
  - it reports what it would have run
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import select
import socket
import subprocess
import time
from collections import OrderedDict
from pathlib import Path
from urllib import error, request


def _default_agent_name() -> str:
    hostname = socket.gethostname().strip() or "host"
    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            machine_id = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if machine_id:
            return f"{hostname}-{machine_id[:8]}"
    return hostname


def _default_secret_file() -> Path:
    configured = os.getenv("SLAID_AGENT_SECRET_FILE", "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".slaid" / "agent.secret"


def _load_secret_file(path: Path) -> str | None:
    try:
        secret = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return secret or None


def _save_secret_file(path: Path, secret: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{secret.strip()}\n", encoding="utf-8")
    except OSError as exc:
        print(f"[agent] unable to persist secret file {path}: {exc}")
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _is_auth_error(exc: Exception) -> bool:
    return isinstance(exc, error.HTTPError) and exc.code in {401, 403}


def _is_missing_agent_error(exc: Exception) -> bool:
    return isinstance(exc, error.HTTPError) and exc.code == 404


def _recover_agent_enrollment(exc: Exception, purpose: str) -> bool:
    if _is_auth_error(exc):
        print("[agent] stored secret rejected; requesting a new enrollment secret")
    elif _is_missing_agent_error(exc):
        print(f"[agent] backend no longer knows agent {AGENT_NAME} during {purpose}; re-enrolling")
    else:
        return False

    ensure_registered(force_new_secret=True)
    return True


def _parse_source_mapping(raw_value: str | None) -> dict[str, str]:
    mapping: OrderedDict[str, str] = OrderedDict()
    if not raw_value:
        return {}

    for chunk in raw_value.split(";"):
        item = chunk.strip()
        if not item:
            continue
        key, separator, value = item.partition("=")
        if not separator:
            print(f"[agent] ignoring malformed source mapping: {item}")
            continue
        log_type = key.strip().lower()
        source_value = value.strip()
        if not log_type or not source_value:
            print(f"[agent] ignoring malformed source mapping: {item}")
            continue
        mapping[log_type] = source_value
    return dict(mapping)


API_BASE = os.getenv("SLAID_API_BASE", "http://127.0.0.1:8000")
AGENT_NAME = os.getenv("SLAID_AGENT_NAME", _default_agent_name())
HOSTNAME = os.getenv("SLAID_AGENT_HOST", socket.gethostname())
MASTER_TOKEN = os.getenv("SLAID_AGENT_MASTER_TOKEN", os.getenv("SLAID_AGENT_TOKEN", "slaid-demo-token"))
AGENT_SECRET_FILE = _default_secret_file()
_configured_secret = os.getenv("SLAID_AGENT_SECRET")
if _configured_secret is not None:
    _configured_secret = _configured_secret.strip()
if _configured_secret and _configured_secret.lower() not in {"__auto__", "auto"}:
    AGENT_SECRET = _configured_secret
else:
    AGENT_SECRET = _load_secret_file(AGENT_SECRET_FILE)
POLL_INTERVAL = float(os.getenv("SLAID_AGENT_POLL_SECONDS", "2"))
SAFE_MODE = os.getenv("SLAID_AGENT_SAFE_MODE", "true").lower() == "true"

LOG_SOURCES = {
    "auth": os.getenv("SLAID_AUTH_LOG", "/var/log/auth.log"),
    "syslog": os.getenv("SLAID_SYSLOG_LOG", "/var/log/syslog"),
    "audit": os.getenv("SLAID_AUDIT_LOG", "/var/log/audit/audit.log"),
    "web": os.getenv("SLAID_WEB_LOG", "/var/log/apache2/access.log"),
}
JOURNAL_SOURCES = {
    "auth": os.getenv("SLAID_AUTH_JOURNAL", "ssh.service,sudo"),
    "syslog": os.getenv("SLAID_SYSLOG_JOURNAL", "kernel"),
    "audit": os.getenv("SLAID_AUDIT_JOURNAL", "auditd.service"),
    "web": os.getenv("SLAID_WEB_JOURNAL", "apache2.service,httpd.service,nginx.service"),
}
LOG_SOURCES.update(_parse_source_mapping(os.getenv("SLAID_EXTRA_LOG_SOURCES")))
JOURNAL_SOURCES.update(_parse_source_mapping(os.getenv("SLAID_EXTRA_JOURNAL_SOURCES")))
SOURCE_TYPES = list(dict.fromkeys([*LOG_SOURCES.keys(), *JOURNAL_SOURCES.keys()]))
JOURNAL_BOOT_LINES = max(0, int(os.getenv("SLAID_JOURNAL_BOOT_LINES", "200")))

ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?")
SYSLOG_TS_RE = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}")
APACHE_TS_RE = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+\-]\d{4})\]")
AUDIT_TS_RE = re.compile(r"audit\((\d+(?:\.\d+)?):\d+\)")


def post_json(path: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = request.Request(
        f"{API_BASE}{path}",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_json(path: str, headers: dict | None = None) -> list[dict]:
    req = request.Request(f"{API_BASE}{path}", headers=headers or {})
    with request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _normalize_secret(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def extract_timestamp(line: str) -> str | None:
    if match := ISO_TS_RE.search(line):
        return match.group(0)
    if match := SYSLOG_TS_RE.search(line):
        return match.group(0)
    if match := APACHE_TS_RE.search(line):
        return match.group(1)
    if match := AUDIT_TS_RE.search(line):
        return match.group(1)
    return None


def register(force_new_secret: bool = False) -> str:
    global AGENT_SECRET
    payload = {
        "name": AGENT_NAME,
        "host": HOSTNAME,
        "role": "log_collector",
        "token": MASTER_TOKEN,
    }
    secret = None if force_new_secret else _normalize_secret(AGENT_SECRET)
    if secret:
        payload["agent_secret"] = secret
    response = post_json("/agents/register", payload)
    returned_secret = _normalize_secret(response.get("agent_secret")) or secret
    if not returned_secret:
        raise RuntimeError("backend did not return an agent secret")
    AGENT_SECRET = returned_secret
    _save_secret_file(AGENT_SECRET_FILE, returned_secret)
    return returned_secret


def ensure_registered(force_new_secret: bool = False) -> str:
    global AGENT_SECRET
    try:
        return register(force_new_secret=force_new_secret)
    except error.HTTPError as exc:
        if not force_new_secret and _is_auth_error(exc):
            print("[agent] stored secret rejected; requesting a new enrollment secret")
            AGENT_SECRET = None
            return register(force_new_secret=True)
        raise


def heartbeat(events_proc: int, last_error: str | None = None) -> None:
    payload = {
        "token": AGENT_SECRET,
        "host": HOSTNAME,
        "events_proc": events_proc,
        "last_error": last_error,
    }
    try:
        post_json(f"/agents/{AGENT_NAME}/heartbeat", payload)
    except error.HTTPError as exc:
        if not _recover_agent_enrollment(exc, "heartbeat"):
            raise
        payload["token"] = AGENT_SECRET
        post_json(f"/agents/{AGENT_NAME}/heartbeat", payload)


class LogTailer:
    def __init__(self, path: str):
        self.path = Path(path)
        self.offset = 0
        self._warned_missing = False
        self._warned_unreadable = False

    def read_new_lines(self) -> list[str]:
        if not self.path.exists() or not self.path.is_file():
            if not self._warned_missing:
                print(f"[agent] log source missing: {self.path}")
                self._warned_missing = True
            return []
        if not os.access(self.path, os.R_OK):
            if not self._warned_unreadable:
                print(f"[agent] log source unreadable: {self.path}")
                self._warned_unreadable = True
            return []
        with self.path.open("r", encoding="utf-8", errors="ignore") as handle:
            handle.seek(self.offset)
            lines = [line.strip() for line in handle.readlines() if line.strip()]
            self.offset = handle.tell()
            self._warned_missing = False
            self._warned_unreadable = False
            return lines


class JournalTailer:
    def __init__(self, selectors: str, boot_lines: int = JOURNAL_BOOT_LINES):
        self.selectors = [item.strip() for item in selectors.split(",") if item.strip()]
        self.processes: dict[str, subprocess.Popen] = {}
        self.boot_lines = max(0, int(boot_lines))
        self._bootstrapped_selectors: set[str] = set()
        self._warned = False

    def read_new_lines(self) -> list[str]:
        lines = []
        for selector in self.selectors:
            if selector not in self._bootstrapped_selectors:
                lines.extend(self._bootstrap_stream(selector))
                self._bootstrapped_selectors.add(selector)
            else:
                lines.extend(self._read_stream(selector))
        return lines

    def _journal_command(self, selector: str, *, follow: bool, boot_lines: int | None = None) -> list[str]:
        cmd = ["journalctl", "--no-pager", "-o", "short"]
        if follow:
            cmd.extend(["-f", "-n", "0"])
        else:
            cmd.extend(["-n", str(max(0, boot_lines or 0))])
        if "." in selector:
            cmd.extend(["-u", selector])
        else:
            cmd.extend(["-t", selector])
        return cmd

    @staticmethod
    def _filter_lines(raw_lines: list[str]) -> list[str]:
        return [line for line in (item.strip() for item in raw_lines) if line and not line.startswith("-- ")]

    @staticmethod
    def _merge_bootstrap_lines(snapshot_lines: list[str], follow_lines: list[str]) -> list[str]:
        max_overlap = min(len(snapshot_lines), len(follow_lines))
        for size in range(max_overlap, 0, -1):
            if snapshot_lines[-size:] == follow_lines[:size]:
                return snapshot_lines + follow_lines[size:]
        return snapshot_lines + follow_lines

    def _snapshot_lines(self, selector: str) -> list[str]:
        if self.boot_lines <= 0:
            return []
        result = subprocess.run(
            self._journal_command(selector, follow=False, boot_lines=self.boot_lines),
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            stderr = (result.stderr or "").strip()
            if not self._warned:
                print(f"[agent] journal snapshot failed for selector {selector}: {stderr or result.returncode}")
                self._warned = True
            return []
        return self._filter_lines((result.stdout or "").splitlines())

    def _start_process(self, selector: str) -> subprocess.Popen | None:
        try:
            process = subprocess.Popen(
                self._journal_command(selector, follow=True),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            self.processes[selector] = process
            return process
        except Exception as exc:
            if not self._warned:
                print(f"[agent] journal unavailable for selector {selector}: {exc}")
                self._warned = True
            return None

    def _drain_process(self, selector: str) -> list[str]:
        process = self.processes.get(selector)
        if process is None or process.stdout is None:
            return []

        ready, _, _ = select.select([process.stdout], [], [], 0)
        if not ready:
            return []

        lines = []
        while True:
            ready, _, _ = select.select([process.stdout], [], [], 0)
            if not ready:
                break
            line = process.stdout.readline()
            if not line:
                break
            lines.append(line)

        if process.poll() not in (None, 0):
            stderr = process.stderr.read().strip() if process.stderr else ""
            if not self._warned:
                print(f"[agent] journal stream failed for selector {selector}: {stderr}")
                self._warned = True
        return self._filter_lines(lines)

    def _bootstrap_stream(self, selector: str) -> list[str]:
        process = self.processes.get(selector)
        if process is None or process.poll() is not None:
            process = self._start_process(selector)
            if process is None:
                return []

        snapshot_lines = self._snapshot_lines(selector)
        follow_lines = self._drain_process(selector)
        if process.poll() in (None, 0):
            self._warned = False
        return self._merge_bootstrap_lines(snapshot_lines, follow_lines)

    def _read_stream(self, selector: str) -> list[str]:
        process = self.processes.get(selector)
        if process is None or process.poll() is not None:
            process = self._start_process(selector)
            if process is None:
                return []

        lines = self._drain_process(selector)
        if process.poll() in (None, 0):
            self._warned = False
        return lines

    def close(self) -> None:
        for process in self.processes.values():
            if process.poll() is None:
                process.terminate()
        self.processes.clear()


def build_tailer(log_type: str, path: str):
    log_path = Path(path) if path else None
    if log_path and log_path.exists() and log_path.is_file() and os.access(log_path, os.R_OK):
        return LogTailer(path)

    selectors = JOURNAL_SOURCES.get(log_type)
    if selectors:
        return JournalTailer(selectors)

    return LogTailer(path)


def build_payload(log_type: str, source: str, lines: list[str]) -> dict | None:
    if not lines:
        return None
    logs = []
    for line in lines:
        logs.append(
            {
                "log_type": log_type,
                "source": source,
                "content": line,
                "content_hash": hashlib.sha256(line.encode("utf-8")).hexdigest(),
                "timestamp": extract_timestamp(line),
            }
        )
    return {"agent_name": AGENT_NAME, "host": HOSTNAME, "token": AGENT_SECRET, "logs": logs}


def send_logs(tailers: dict[str, object]) -> int:
    accepted = 0
    for log_type, tailer in tailers.items():
        lines = tailer.read_new_lines()
        source = str(tailer.path) if hasattr(tailer, "path") else f"journal:{','.join(getattr(tailer, 'selectors', []))}"
        payload = build_payload(log_type, source, lines)
        if payload:
            try:
                result = post_json("/ingest", payload)
            except error.HTTPError as exc:
                if not _recover_agent_enrollment(exc, f"ingest from {log_type}"):
                    raise
                payload["token"] = AGENT_SECRET
                result = post_json("/ingest", payload)
            accepted += result.get("accepted", 0)
    return accepted


def execute_command(command: dict) -> tuple[bool, str]:
    action = command.get("action")
    target = command.get("target") or ""
    payload = command.get("payload") or ""
    allowed_actions = {"block_ip", "unblock_ip", "kill_process"}

    if action not in allowed_actions:
        return False, f"rejected unsupported action: {action}"

    if SAFE_MODE:
        return True, f"safe_mode=true; would execute {action} target={target} payload={payload}"

    try:
        if action == "block_ip":
            cmd = ["iptables", "-A", "INPUT", "-s", target, "-j", "DROP"]
        elif action == "unblock_ip":
            cmd = ["iptables", "-D", "INPUT", "-s", target, "-j", "DROP"]
        elif action == "kill_process":
            cmd = ["pkill", "-f", target]
        else:
            return False, f"unsupported action: {action}"

        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
        output = (result.stdout or "") + (result.stderr or "")
        return result.returncode == 0, output.strip() or "completed"
    except Exception as exc:
        return False, str(exc)


def poll_commands() -> None:
    headers = {"X-Agent-Token": AGENT_SECRET}
    try:
        commands = get_json(f"/agents/{AGENT_NAME}/commands", headers=headers)
    except error.HTTPError as exc:
        if not _recover_agent_enrollment(exc, "command poll"):
            raise
        headers = {"X-Agent-Token": AGENT_SECRET}
        commands = get_json(f"/agents/{AGENT_NAME}/commands", headers=headers)
    for command in commands:
        success, output = execute_command(command)
        payload = {
            "token": AGENT_SECRET,
            "command_id": command["id"],
            "success": success,
            "output": output,
            "lock_token": command.get("lock_token"),
        }
        try:
            post_json(f"/agents/{AGENT_NAME}/results", payload)
        except error.HTTPError as exc:
            if not _recover_agent_enrollment(exc, "command result"):
                raise
            payload["token"] = AGENT_SECRET
            post_json(f"/agents/{AGENT_NAME}/results", payload)


def main() -> None:
    tailers = {}
    total_forwarded = 0
    for name in SOURCE_TYPES:
        path = LOG_SOURCES.get(name, "")
        tailers[name] = build_tailer(name, path)
    print("[agent] starting")
    print(f"[agent] backend={API_BASE}")
    print(f"[agent] safe_mode={SAFE_MODE}")
    print(f"[agent] poll_interval={POLL_INTERVAL}s")
    print(f"[agent] sources={len(tailers)}")
    for name in SOURCE_TYPES:
        if name in tailers and hasattr(tailers[name], "path"):
            print(f"[agent] source {name}: {getattr(tailers[name], 'path')}")
        elif name in tailers and hasattr(tailers[name], "selectors"):
            print(f"[agent] source {name}: journal {','.join(tailers[name].selectors)}")
    ensure_registered()
    print(f"[agent] enrolled as {AGENT_NAME}")
    try:
        while True:
            try:
                accepted = send_logs(tailers)
                total_forwarded += accepted
                if accepted:
                    print(f"[agent] forwarded {accepted} log(s); total={total_forwarded}")
                poll_commands()
                heartbeat(total_forwarded)
            except error.URLError as exc:
                try:
                    heartbeat(total_forwarded, str(exc.reason))
                except error.URLError:
                    pass
            time.sleep(POLL_INTERVAL)
    finally:
        for tailer in tailers.values():
            if hasattr(tailer, "close"):
                tailer.close()


if __name__ == "__main__":
    main()
