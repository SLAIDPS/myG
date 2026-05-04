from __future__ import annotations

import os
import socket
import time
from pathlib import Path
from urllib import error

from agents.enterprise_client import CheckpointStore, default_agent_id, default_checkpoint_file, post_json, sha256_hex
from agents.host_agent import build_tailer, extract_timestamp, LOG_SOURCES, SOURCE_TYPES


CONTROL_PLANE_BASE = os.getenv("SLAID_CONTROL_PLANE_BASE", os.getenv("SLAID_API_BASE", "http://127.0.0.1:8000"))
AGENT_ID = os.getenv("SLAID_AGENT_ID", default_agent_id())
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
POLL_INTERVAL = float(os.getenv("SLAID_AGENT_POLL_SECONDS", "2"))
SECRET_FILE = Path(os.getenv("SLAID_ENTERPRISE_SECRET_FILE", str(Path.home() / ".slaid" / "enterprise-agent.secret"))).expanduser()
CHECKPOINTS = CheckpointStore(default_checkpoint_file("enterprise-linux-checkpoints.json"))
AGENT_SECRET = None
CAPABILITIES = ["detect_only", "linux_file_tail", "linux_journal", "raw_batch"]


def _load_secret() -> str | None:
    try:
        secret = SECRET_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return secret or None


def _save_secret(secret: str) -> None:
    SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(f"{secret}\n", encoding="utf-8")


def _source_checkpoint(source_type: str, tailer, last_line: str | None) -> str | None:
    if hasattr(tailer, "offset"):
        return f"offset:{getattr(tailer, 'offset')}"
    if last_line:
        return f"sha256:{sha256_hex(last_line)}"
    return CHECKPOINTS.get_checkpoint(source_type)


def _source_health(source_type: str, tailer) -> dict:
    status = "healthy"
    detail = None
    if hasattr(tailer, "path") and not getattr(tailer, "path").exists():
        status = "fallback"
        detail = "file-missing"
    if hasattr(tailer, "selectors"):
        detail = f"journal:{','.join(getattr(tailer, 'selectors', []))}"
    return {
        "source_type": source_type,
        "status": status,
        "detail": detail,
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
        "os_type": "linux",
        "organization_id": ORGANIZATION_ID,
        "campus_id": CAMPUS_ID,
        "site_id": SITE_ID,
        "host_group_id": HOST_GROUP_ID,
        "collector_id": COLLECTOR_ID,
        "agent_version": AGENT_VERSION,
        "enrollment_token": ENROLLMENT_TOKEN,
        "agent_secret": AGENT_SECRET,
        "capabilities": CAPABILITIES,
        "source_health": [_source_health(source_type, build_tailer(source_type, LOG_SOURCES.get(source_type, ""))) for source_type in SOURCE_TYPES],
    }
    response = post_json(CONTROL_PLANE_BASE, "/v1/agents/enroll", payload)
    AGENT_SECRET = response["agent_secret"]
    _save_secret(AGENT_SECRET)
    return AGENT_SECRET


def heartbeat(tailers: dict[str, object], events_proc: int, last_error: str | None = None) -> None:
    payload = {
        "token": AGENT_SECRET,
        "collector_id": COLLECTOR_ID,
        "events_proc": events_proc,
        "last_error": last_error,
        "source_health": [_source_health(source_type, tailer) for source_type, tailer in tailers.items()],
        "last_checkpoint": CHECKPOINTS.state.get("sources", {}),
    }
    post_json(CONTROL_PLANE_BASE, f"/v1/agents/{AGENT_ID}/heartbeat", payload)


def build_batch(tailers: dict[str, object]) -> dict | None:
    events = []
    first_event_time = None
    last_event_time = None
    for source_type, tailer in tailers.items():
        lines = tailer.read_new_lines()
        if not lines:
            continue
        for line in lines:
            sequence = CHECKPOINTS.next_sequence(source_type)
            event_time = extract_timestamp(line)
            checkpoint = _source_checkpoint(source_type, tailer, line)
            events.append(
                {
                    "agent_id": AGENT_ID,
                    "host_id": HOST_ID,
                    "os_type": "linux",
                    "campus_id": CAMPUS_ID,
                    "site_id": SITE_ID,
                    "collector_id": COLLECTOR_ID,
                    "agent_version": AGENT_VERSION,
                    "source_type": source_type,
                    "sequence": sequence,
                    "checkpoint": checkpoint,
                    "event_time": event_time,
                    "ingest_time": None,
                    "raw_payload": line,
                    "payload_sha256": sha256_hex(line),
                    "source_path": str(getattr(tailer, "path", source_type)),
                }
            )
            CHECKPOINTS.update_checkpoint(source_type, checkpoint)
            if event_time and not first_event_time:
                first_event_time = event_time
            if event_time:
                last_event_time = event_time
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
        "source_health": [_source_health(source_type, tailer) for source_type, tailer in tailers.items()],
        "events": events,
    }


def main() -> None:
    global AGENT_SECRET
    AGENT_SECRET = _load_secret()
    tailers = {source_type: build_tailer(source_type, LOG_SOURCES.get(source_type, "")) for source_type in SOURCE_TYPES}
    total_forwarded = 0
    print("[enterprise-agent] starting")
    print(f"[enterprise-agent] control_plane={CONTROL_PLANE_BASE}")
    print(f"[enterprise-agent] collector={COLLECTOR_ID}")
    print(f"[enterprise-agent] campus={CAMPUS_ID}")
    print(f"[enterprise-agent] site={SITE_ID or '-'}")
    print(f"[enterprise-agent] poll_interval={POLL_INTERVAL}s")
    print(f"[enterprise-agent] sources={', '.join(SOURCE_TYPES)}")
    enroll()
    print(f"[enterprise-agent] enrolled as {AGENT_ID}")
    while True:
        try:
            batch = build_batch(tailers)
            if batch:
                result = post_json(CONTROL_PLANE_BASE, f"/v1/collectors/{COLLECTOR_ID}/batches", batch)
                accepted = int(result.get("accepted", 0))
                alerts_created = int(result.get("alerts_created", 0))
                total_forwarded += accepted
                CHECKPOINTS.save()
                print(
                    f"[enterprise-agent] forwarded {accepted} event(s); alerts={alerts_created}; "
                    f"total={total_forwarded}; archive={result.get('archive_id')}"
                )
            heartbeat(tailers, total_forwarded)
        except error.HTTPError as exc:
            heartbeat(tailers, total_forwarded, f"http:{exc.code}")
        except error.URLError as exc:
            try:
                heartbeat(tailers, total_forwarded, str(exc.reason))
            except Exception:
                pass
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
