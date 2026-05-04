from __future__ import annotations

import hashlib
import json
import os
import socket
from pathlib import Path
from urllib import request


def default_agent_id() -> str:
    hostname = socket.gethostname().strip() or "host"
    for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            machine_id = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if machine_id:
            return f"{hostname}-{machine_id[:8]}"
    return hostname


def default_checkpoint_file(filename: str) -> Path:
    return Path(os.getenv("SLAID_CHECKPOINT_FILE", str(Path.home() / ".slaid" / filename))).expanduser()


def post_json(base_url: str, path: str, payload: dict) -> dict:
    body = json.dumps(payload).encode("utf-8")
    req = request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


class CheckpointStore:
    def __init__(self, path: Path):
        self.path = path
        self.state = self._load()

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"sources": {}}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.state, sort_keys=True, indent=2), encoding="utf-8")

    def source_state(self, source_type: str) -> dict:
        return self.state.setdefault("sources", {}).setdefault(source_type, {"sequence": 0, "checkpoint": None})

    def next_sequence(self, source_type: str) -> int:
        source = self.source_state(source_type)
        source["sequence"] = int(source.get("sequence", 0)) + 1
        return source["sequence"]

    def update_checkpoint(self, source_type: str, checkpoint: str | None) -> None:
        source = self.source_state(source_type)
        source["checkpoint"] = checkpoint

    def get_checkpoint(self, source_type: str) -> str | None:
        return self.source_state(source_type).get("checkpoint")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
