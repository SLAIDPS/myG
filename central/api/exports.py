from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from central.auth import random_id
from central.middleware.rbac import require_permission
from central.models.schemas import ExportJobRequest


router = APIRouter(prefix="/api/v1/export", tags=["export"])


async def _load_resource(request: Request, resource: str, filters: dict[str, Any]) -> list[dict[str, Any]]:
    store = request.app.state.store
    if resource == "logs":
        return await store.list_logs(
            agent_id=filters.get("agent_id"),
            log_type=filters.get("log_type"),
            detection_result=filters.get("detection_result"),
            severity=filters.get("severity"),
            query=filters.get("q"),
            limit=int(filters.get("limit", 1000)),
        )
    if resource == "alerts":
        return await store.list_alerts(
            status=filters.get("status"),
            severity=filters.get("severity"),
            assigned_to=filters.get("assigned_to"),
            agent_id=filters.get("agent_id"),
            query=filters.get("q"),
            limit=int(filters.get("limit", 1000)),
        )
    if resource == "commands":
        return await store.list_commands(
            agent_id=filters.get("agent_id"),
            status=filters.get("status"),
            command_type=filters.get("command_type"),
            limit=int(filters.get("limit", 1000)),
        )
    if resource == "blocked-ips":
        return await store.list_blocked_ips(status=filters.get("status", ""))
    raise HTTPException(status_code=404, detail="Unsupported export resource")


def _serialize_items(fmt: str, items: list[dict[str, Any]]) -> str:
    if fmt == "json":
        return json.dumps(items, default=str)
    if fmt == "csv":
        fieldnames: list[str] = sorted({key for row in items for key in row.keys()}) if items else []
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=fieldnames)
        writer.writeheader()
        for row in items:
            writer.writerow({key: json.dumps(value, default=str) if isinstance(value, (dict, list)) else value for key, value in row.items()})
        return buffer.getvalue()
    raise HTTPException(status_code=400, detail="Unsupported export format")


@router.post("/{resource}")
async def create_export_job(resource: str, payload: ExportJobRequest, request: Request, _user=Depends(require_permission("L1"))):
    now = datetime.now(UTC)
    job_id = random_id("EXP")
    await request.app.state.store.create_export_job(
        {
            "job_id": job_id,
            "resource": resource,
            "format": payload.format,
            "status": "queued",
            "created_at": now,
            "filters": payload.filters,
        }
    )
    items = await _load_resource(request, resource, payload.filters)
    content = _serialize_items(payload.format, items)
    updated = await request.app.state.store.update_export_job(
        job_id,
        {
            "status": "completed",
            "completed_at": datetime.now(UTC),
            "count": len(items),
            "content": content,
        },
    )
    request.app.state.events.publish("export.completed", {"job_id": job_id, "resource": resource, "count": len(items)})
    return updated


@router.get("/jobs/{job_id}")
async def get_export_job(job_id: str, request: Request, _user=Depends(require_permission("L1"))):
    job = await request.app.state.store.get_export_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Export job not found")
    return job
