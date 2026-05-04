from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request

from central.middleware.rbac import ensure_permission, get_current_user
from central.models.schemas import AIAnalyzeRequest


router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


def _recommend_action(log_data: dict, detection: dict) -> dict:
    ip = log_data.get("ip")
    should_block = detection.get("detection_result") == "Attack" and detection.get("threat_score", 0) >= 80 and bool(ip)
    return {
        "should_block": should_block,
        "ip": ip,
        "action": "block_ip" if should_block else "observe",
        "priority": "high" if should_block else "medium" if detection.get("detection_result") == "Suspicious" else "low",
    }


@router.post("/analyze")
async def analyze(payload: AIAnalyzeRequest, request: Request, actor=Depends(get_current_user)):
    await ensure_permission(request, actor, "L2")
    raw_log = None
    if payload.raw_log_id:
        raw_log = await request.app.state.store.get_raw_log(payload.raw_log_id)
        if raw_log is None:
            raise HTTPException(status_code=404, detail="Raw log not found")
    log_data = payload.log or (raw_log or {}).get("log_data")
    if not isinstance(log_data, dict):
        raise HTTPException(status_code=400, detail="No log payload available")

    normalized = {
        "verified_agent_id": payload.agent_id or (raw_log or {}).get("agent_id") or "adhoc-agent",
        "verified_campus": (raw_log or {}).get("campus"),
        "received_at": datetime.now(UTC),
        "timestamp": log_data.get("timestamp"),
        "log_type": log_data.get("log_type", (raw_log or {}).get("log_type", "audit")),
        "log_data": log_data,
    }
    if normalized["log_type"] == "audit":
        detection = request.app.state.runtime.ml_engine.push_and_detect(normalized) or {
            "detection_result": "Normal",
            "detection_confidence": 0.5,
            "threat_score": 0,
            "gbm_prob": 0.0,
            "mse": None,
        }
    else:
        rule_result = request.app.state.runtime.rule_engine.evaluate(normalized | log_data)
        matches = rule_result["rule_matches"]
        detection = {
            "detection_result": "Attack" if matches else "Normal",
            "detection_confidence": 1.0 if matches else 0.99,
            "threat_score": rule_result["threat_score"],
            "rule_matches": matches,
        }
    recommendation = _recommend_action(log_data, detection)
    return {
        "analysis": detection,
        "recommendation": recommendation,
        "input": {"raw_log_id": payload.raw_log_id, "agent_id": normalized["verified_agent_id"]},
    }
