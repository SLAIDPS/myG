from __future__ import annotations

import json
import os
import socket
import subprocess
import time
from pathlib import Path
from urllib import error

from agents.enterprise_client import CheckpointStore, default_checkpoint_file, post_json, sha256_hex


CONTROL_PLANE_BASE = os.getenv("SLAID_CONTROL_PLANE_BASE", os.getenv("SLAID_API_BASE", "http://127.0.0.1:8000"))
AGENT_ID = os.getenv("SLAID_AGENT_ID", socket.gethostname())
HOST_ID = os.getenv("SLAID_HOST_ID", AGENT_ID)
HOSTNAME = os.getenv("SLAID_HOSTNAME", socket.gethostname())
ORGANIZATION_ID = os.getenv("SLAID_ORGANIZATION_ID", "default-org")
CAMPUS_ID = os.getenv("SLAID_CAMPUS_ID", "main-campus")
SITE_ID = os.getenv("SLAID_SITE_ID") or None
HOST_GROUP_ID = os.getenv("SLAID_HOST_GROUP_ID") or None
COLLECTOR_ID = os.getenv("SLAID_COLLECTOR_ID", f"{CAMPUS_ID}-collector")
COLLECTOR_TOKEN = os.getenv("SLAID_COLLECTOR_TOKEN", os.getenv("SLAID_COLLECTOR_SHARED_TOKEN", "slaid-demo-token"))
ENROLLMENT_TOKEN = os.getenv("SLAID_ENTERPRISE_ENROLLMENT_TOKEN", os.getenv("SLAID_AGENT_MASTER_TOKEN", "slaid-demo-token"))
AGENT_VERSION = os.getenv("SLAID_AGENT_VERSION", "2.0.0")
POLL_INTERVAL = float(os.getenv("SLAID_AGENT_POLL_SECONDS", "5"))
SECRET_FILE = Path(os.getenv("SLAID_ENTERPRISE_SECRET_FILE", str(Path.home() / ".slaid" / "windows-agent.secret"))).expanduser()
CHECKPOINTS = CheckpointStore(default_checkpoint_file("enterprise-windows-checkpoints.json"))
AGENT_SECRET = None
WINDOWS_CHANNELS = {
    "windows_security": os.getenv("SLAID_WINDOWS_SECURITY_LOG", "Security"),
    "windows_system": os.getenv("SLAID_WINDOWS_SYSTEM_LOG", "System"),
    "windows_application": os.getenv("SLAID_WINDOWS_APPLICATION_LOG", "Application"),
    "windows_sysmon": os.getenv("SLAID_WINDOWS_SYSMON_LOG", "Microsoft-Windows-Sysmon/Operational"),
    "windows_powershell": os.getenv("SLAID_WINDOWS_POWERSHELL_LOG", "Microsoft-Windows-PowerShell/Operational"),
    "windows_defender": os.getenv("SLAID_WINDOWS_DEFENDER_LOG", "Microsoft-Windows-Windows Defender/Operational"),
}
CAPABILITIES = ["detect_only", "windows_eventlog", "sysmon", "powershell", "defender"]


def _load_secret() -> str | None:
    try:
        secret = SECRET_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return secret or None


def _save_secret(secret: str) -> None:
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(f"{secret}\n", encoding="utf-8")


def build_powershell_query(channel: str, last_record_id: int, max_events: int = 128) -> list[str]:
    script = (
        "$ErrorActionPreference='Stop';"
        f"$events=Get-WinEvent -LogName '{channel}' -MaxEvents {max_events};"
        f"$events=$events | Where-Object {{$_.RecordId -gt {int(last_record_id)}}} | Sort-Object RecordId;"
        "$events | Select-Object RecordId,TimeCreated,ProviderName,LevelDisplayName,Id,Message,LogName | ConvertTo-Json -Compress"
    )
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]


def _read_channel(source_type: str, channel: str) -> tuple[list[dict], str | None]:
    last_checkpoint = CHECKPOINTS.get_checkpoint(source_type)
    last_record_id = int(str(last_checkpoint or "0").split(":")[-1] or 0)
    result = subprocess.run(
        build_powershell_query(channel, last_record_id),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "").strip() or f"failed to read {channel}")
    payload = (result.stdout or "").strip()
    if not payload:
        return [], last_checkpoint
    try:
        events = json.loads(payload)
    except json.JSONDecodeError:
        return [], last_checkpoint
    if isinstance(events, dict):
        events = [events]
    translated = []
    updated_checkpoint = last_checkpoint
    for item in events:
        record_id = int(item.get("RecordId") or 0)
        checkpoint = f"record:{record_id}"
        raw_payload = json.dumps(item, sort_keys=True)
        translated.append(
            {
                "agent_id": AGENT_ID,
                "host_id": HOST_ID,
                "os_type": "windows",
                "campus_id": CAMPUS_ID,
                "site_id": SITE_ID,
                "collector_id": COLLECTOR_ID,
                "agent_version": AGENT_VERSION,
                "source_type": source_type,
                "sequence": CHECKPOINTS.next_sequence(source_type),
                "checkpoint": checkpoint,
                "event_time": item.get("TimeCreated"),
                "ingest_time": None,
                "raw_payload": raw_payload,
                "payload_sha256": sha256_hex(raw_payload),
                "source_path": channel,
            }
        )
        updated_checkpoint = checkpoint
    return translated, updated_checkpoint


def _source_health(source_type: str) -> dict:
    return {
        "source_type": source_type,
        "status": "healthy",
        "detail": WINDOWS_CHANNELS[source_type],
        "checkpoint": CHECKPOINTS.get_checkpoint(source_type),
    }


def enroll() -> str:
    global AGENT_SECRET
    if AGENT_SECRET is None:
        AGENT_SECRET = _load_secret()
    payload = {
        "agent_id": AGENT_ID,
        "host_id": HOST_ID,
        "hostname": HOSTNAME,
        "os_type": "windows",
        "organization_id": ORGANIZATION_ID,
        "campus_id": CAMPUS_ID,
        "site_id": SITE_ID,
        "host_group_id": HOST_GROUP_ID,
        "collector_id": COLLECTOR_ID,
        "agent_version": AGENT_VERSION,
        "enrollment_token": ENROLLMENT_TOKEN,
        "agent_secret": AGENT_SECRET,
        "capabilities": CAPABILITIES,
        "source_health": [_source_health(source_type) for source_type in WINDOWS_CHANNELS],
    }
    response = post_json(CONTROL_PLANE_BASE, "/v1/agents/enroll", payload)
    AGENT_SECRET = response["agent_secret"]
    _save_secret(AGENT_SECRET)
    return AGENT_SECRET


def heartbeat(events_proc: int, last_error: str | None = None) -> None:
    payload = {
        "token": AGENT_SECRET,
        "collector_id": COLLECTOR_ID,
        "events_proc": events_proc,
        "last_error": last_error,
        "source_health": [_source_health(source_type) for source_type in WINDOWS_CHANNELS],
        "last_checkpoint": CHECKPOINTS.state.get("sources", {}),
    }
    post_json(CONTROL_PLANE_BASE, f"/v1/agents/{AGENT_ID}/heartbeat", payload)


def build_batch() -> dict | None:
    events = []
    first_event_time = None
    last_event_time = None
    for source_type, channel in WINDOWS_CHANNELS.items():
        translated, checkpoint = _read_channel(source_type, channel)
        if checkpoint:
            CHECKPOINTS.update_checkpoint(source_type, checkpoint)
        for event in translated:
            events.append(event)
            if event["event_time"] and not first_event_time:
                first_event_time = event["event_time"]
            if event["event_time"]:
                last_event_time = event["event_time"]
    if not events:
        return None
    return {
        "collector_token": COLLECTOR_TOKEN,
        "organization_id": ORGANIZATION_ID,
        "campus_id": CAMPUS_ID,
        "site_id": SITE_ID,
        "compression": "gzip",
        "replay": False,
        "first_event_time": first_event_time,
        "last_event_time": last_event_time,
        "source_health": [_source_health(source_type) for source_type in WINDOWS_CHANNELS],
        "events": events,
    }


def main() -> None:
    global AGENT_SECRET
    AGENT_SECRET = _load_secret()
    total_forwarded = 0
    print("[windows-agent] starting")
    print(f"[windows-agent] control_plane={CONTROL_PLANE_BASE}")
    print(f"[windows-agent] collector={COLLECTOR_ID}")
    print(f"[windows-agent] campus={CAMPUS_ID}")
    print(f"[windows-agent] site={SITE_ID or '-'}")
    print(f"[windows-agent] poll_interval={POLL_INTERVAL}s")
    print(f"[windows-agent] channels={', '.join(WINDOWS_CHANNELS.values())}")
    enroll()
    print(f"[windows-agent] enrolled as {AGENT_ID}")
    while True:
        try:
            batch = build_batch()
            if batch:
                result = post_json(CONTROL_PLANE_BASE, f"/v1/collectors/{COLLECTOR_ID}/batches", batch)
                accepted = int(result.get("accepted", 0))
                alerts_created = int(result.get("alerts_created", 0))
                total_forwarded += accepted
                CHECKPOINTS.save()
                print(
                    f"[windows-agent] forwarded {accepted} event(s); alerts={alerts_created}; "
                    f"total={total_forwarded}; archive={result.get('archive_id')}"
                )
            heartbeat(total_forwarded)
        except error.HTTPError as exc:
            heartbeat(total_forwarded, f"http:{exc.code}")
        except Exception as exc:
            try:
                heartbeat(total_forwarded, str(exc))
            except Exception:
                pass
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
