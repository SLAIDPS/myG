from __future__ import annotations

from typing import Any


RULE_POINTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 2,
}


def calculate_threat_score(
    mse: float,
    gbm_prob: float,
    rule_matches: list[dict[str, Any]],
    stats: dict[str, float],
) -> int:
    attack_thresh = float(stats.get("attack_thresh", 0.063477))
    mse_position = min(max(mse / max(attack_thresh, 1e-9), 0.0), 1.0)
    mse_points = mse_position * 40.0
    gbm_points = min(max(gbm_prob, 0.0), 1.0) * 40.0
    rule_points = min(sum(RULE_POINTS.get((match.get("severity") or "").lower(), 0) for match in rule_matches), 20)
    return round(min(mse_points + gbm_points + rule_points, 100))


def threat_label(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "Warning"
    if score >= 30:
        return "Suspicious"
    return "Normal"
