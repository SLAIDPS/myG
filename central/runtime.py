from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from datetime import UTC, datetime
from typing import Any

from central.health_checker import HealthChecker
from central.security import RequestVerifier
from central.store import build_store
from central.workers.db_writer import build_alert_document
from central.workers.ml_engine import MLEngine
from central.workers.queue_manager import QueueManager
from central.workers.rule_engine import RuleEngine
from central.ws import EventBus
from central.action_pusher import ActionPusher
from central.config import HMAC_SHARED_SECRET, JWT_SECRET

log = logging.getLogger("slaid.central.runtime")

# ---------------------------------------------------------------------------
# Startup hardening: warn on default secrets
# ---------------------------------------------------------------------------
_DEFAULT_HMAC = "change-me"
_DEFAULT_JWT = "change-this-jwt-secret"


def _check_secrets() -> None:
    from central.config import ALLOW_MEMORY_STORE
    is_default_hmac = HMAC_SHARED_SECRET == _DEFAULT_HMAC
    is_default_jwt = JWT_SECRET == _DEFAULT_JWT

    if is_default_hmac:
        log.warning(
            "⚠️  SECURITY: SLAID_HMAC_SECRET is still the default '%s'.",
            _DEFAULT_HMAC,
        )
    if is_default_jwt:
        log.warning(
            "⚠️  SECURITY: SLAID_JWT_SECRET is still the default value.",
        )

    if not ALLOW_MEMORY_STORE:
        # Production mode – enforce strong secrets
        if is_default_hmac or is_default_jwt:
            log.error("❌ CRITICAL: Default secrets detected in production mode! System halting.")
            raise RuntimeError(
                "SLAID_HMAC_SECRET and SLAID_JWT_SECRET must be changed in production. "
                "Set SLAID_ALLOW_MEMORY_STORE=true to bypass this check for testing."
            )


class CentralRuntime:
    def __init__(self) -> None:
        _check_secrets()
        self.queues = QueueManager.create()
        self.store = build_store()
        self.verifier = RequestVerifier()
        self.ml_engine = MLEngine()
        self.rule_engine = RuleEngine(stats=self.ml_engine.stats)
        self.health_checker = HealthChecker(self.store)
        self.events = EventBus()
        self.events.attach_store(self.store)
        self.tasks: list[asyncio.Task] = []
        self.action_pusher = ActionPusher()
        self.action_history: dict[str, list[datetime]] = {}
        self.last_action: dict[str, dict[str, datetime]] = {}

    async def start(self, rule_workers: int = 1, ml_workers: int = 1, db_workers: int = 1) -> None:
        await self.store.ensure_indexes()
        await self.health_checker.start()
        await self.events.start_tick_loop()
        for _ in range(rule_workers):
            self.tasks.append(asyncio.create_task(self._run_rule_worker()))
        for _ in range(ml_workers):
            self.tasks.append(asyncio.create_task(self._run_ml_worker()))
        for _ in range(db_workers):
            self.tasks.append(asyncio.create_task(self._run_db_worker()))

    async def stop(self) -> None:
        await self.health_checker.stop()
        await self.events.stop_tick_loop()
        for task in self.tasks:
            task.cancel()
        for task in self.tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task

    # ------------------------------------------------------------------
    # Rule worker
    # ------------------------------------------------------------------

    async def _run_rule_worker(self) -> None:
        while True:
            log_document = await self.queues.rule_queue.get()
            try:
                try:
                    rule_result = self.rule_engine.evaluate(log_document | log_document.get("log_data", {}))
                except Exception:
                    log.exception("Rule engine evaluation failed for log; skipping rules")
                    rule_result = {"rule_matches": [], "threat_score": 0, "threat_label": "Normal"}

                matches = rule_result["rule_matches"]
                # Exclude the synthetic benign_event placeholder from detection logic
                real_matches = [m for m in matches if m.get("rule_name") != "benign_event"]

                recommended_action = next(
                    (m.get("suggested_action") for m in real_matches if m.get("suggested_action")), None
                )

                detection = {
                    "detection_result": "Attack" if real_matches else "Normal",
                    "detection_confidence": 1.0 if real_matches else 0.99,
                    "severity": max(
                        (m.get("severity", "low") for m in real_matches),
                        default="low",
                        key=self._severity_rank,
                    ),
                    "rule_matches": matches,
                    "mse": 0.0,
                    "gbm_prob": 0.0,
                    "threat_score": rule_result.get("threat_score", 0),
                    "threat_label": rule_result.get("threat_label", "Normal"),
                    "title": (real_matches[0].get("rule_name") or real_matches[0].get("rule_id")) if real_matches else None,
                    "description": real_matches[0].get("description") if real_matches else None,
                    "recommended_action": recommended_action,
                    "ai_summary": self._ai_summary(
                        "rule",
                        "Attack" if real_matches else "Normal",
                        rule_result.get("threat_score", 0),
                        recommended_action,
                    ),
                }
                # Rule detection complete. Pass to ML pipeline for enrichment.
                await self.queues.ml_queue.put((log_document, detection))
            except Exception:
                log.exception("Rule worker failed to process log")
            finally:
                self.queues.rule_queue.task_done()

    # ------------------------------------------------------------------
    # ML worker  (active detection)
    # ------------------------------------------------------------------

    async def _run_ml_worker(self) -> None:
        while True:
            # ml_queue now receives (log_document, rule_detection) from the rule worker
            log_document, rule_detection = await self.queues.ml_queue.get()
            try:
                ml_detection = self.ml_engine.push_and_detect(log_document)
                
                # Merge logic: Rule results take precedence for critical detections
                final_detection = rule_detection.copy()
                
                if ml_detection:
                    ml_result = ml_detection.get("detection_result", "Normal")
                    
                    # Update with ML metrics
                    final_detection["mse"] = ml_detection.get("mse", 0.0)
                    final_detection["gbm_prob"] = ml_detection.get("gbm_prob", 0.0)
                    
                    # If rule found nothing but ML found an Attack/Suspicious
                    if rule_detection.get("detection_result") == "Normal" and ml_result != "Normal":
                        final_detection["detection_result"] = ml_result
                        final_detection["detection_confidence"] = ml_detection.get("detection_confidence", 0.7)
                        final_detection["threat_score"] = ml_detection.get("threat_score", 50)
                        final_detection["threat_label"] = ml_detection.get("threat_label", "Suspicious")
                        
                        if ml_result == "Attack":
                            final_detection["severity"] = "critical"
                            final_detection["title"] = "ML: Attack pattern detected"
                        else:
                            final_detection["severity"] = "medium"
                            final_detection["title"] = "ML: Suspicious behavior"
                        
                        final_detection["description"] = (
                            f"ML engine detected {ml_result.lower()} activity "
                            f"(confidence {final_detection['detection_confidence']:.2%})"
                        )

                    # Enrichment for existing detections
                    if ml_result == "Attack" and final_detection["detection_result"] == "Attack":
                        final_detection["detection_confidence"] = max(final_detection["detection_confidence"], ml_detection.get("detection_confidence", 0))
                        final_detection["threat_score"] = max(final_detection["threat_score"], ml_detection.get("threat_score", 0))
            except Exception:
                log.exception("ML worker inference failed; falling back to rule detection")
                final_detection = rule_detection

            try:
                ip = self._extract_ip(log_document)
                if not final_detection.get("recommended_action") or final_detection["recommended_action"] == "observe":
                    if final_detection.get("detection_result") == "Attack" and ip:
                        final_detection["recommended_action"] = "block_ip"

                final_detection["ai_summary"] = self._ai_summary(
                    "hybrid",
                    final_detection.get("detection_result"),
                    final_detection.get("threat_score", 0),
                    final_detection.get("recommended_action"),
                )
                
                await self.queues.db_queue.put((log_document, final_detection))
            except Exception:
                log.exception("ML worker failed to process log finalization")
            finally:
                self.queues.ml_queue.task_done()

    # ------------------------------------------------------------------
    # DB / persistence worker
    # ------------------------------------------------------------------

    async def _run_db_worker(self) -> None:
        while True:
            log_document, detection = await self.queues.db_queue.get()
            try:
                raw = await self.store.store_raw_log(
                    {
                        "agent_id": log_document["verified_agent_id"],
                        "campus": log_document.get("verified_campus"),
                        "log_type": log_document.get("log_type"),
                        "timestamp": log_document.get("timestamp"),
                        "received_at": log_document.get("received_at"),
                        "raw_message": log_document.get("log_data", {}).get("raw_message"),
                        "log_data": log_document.get("log_data", {}),
                    }
                )
                stored = await self.store.store_log({**log_document, **detection, "raw_log_id": raw["raw_log_id"]})

                # Publish log.stored with enough context for the dashboard
                self.events.publish(
                    "log.stored",
                    {
                        "agent_id": stored["verified_agent_id"],
                        "log_type": stored.get("log_type"),
                        "detection_result": stored.get("detection_result"),
                        "severity": stored.get("severity"),
                    },
                )

                alert = build_alert_document(stored, detection)
                if alert:
                    created = await self.store.store_alert(alert)
                    # Publish alert.created with UI-relevant fields
                    self.events.publish(
                        "alert.created",
                        {
                            "alert_id": created["alert_id"],
                            "severity": created["severity"],
                            "title": created.get("title"),
                            "detection_result": created.get("detection_result"),
                            "agent_id": created.get("agent_id"),
                            "recommended_action": created.get("recommended_action"),
                        },
                    )
                    await self._maybe_auto_respond(created, log_document)

                # Push fresh aggregate stats after each processed log
                stats = await self.store.get_stats()
                self.events.publish("stats.updated", stats)

            except Exception:
                log.exception("DB worker failed to store log/alert")
            finally:
                self.queues.db_queue.task_done()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _severity_rank(value: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(value, -1)

    @staticmethod
    def _extract_ip(log_document: dict[str, object]) -> str | None:
        log_data = log_document.get("log_data", {})
        if isinstance(log_data, dict):
            ip = log_data.get("ip")
            return str(ip) if ip else None
        return None

    @staticmethod
    def _ai_summary(source: str, result: str | None, threat_score: int | float, action: str | None) -> str:
        label = result or "Undetermined"
        if action:
            return (
                f"{source.upper()} pipeline classified the event as {label} "
                f"with threat score {threat_score} and recommends {action}."
            )
        return f"{source.upper()} pipeline classified the event as {label} with threat score {threat_score}."

    # ------------------------------------------------------------------
    # IPS auto-response
    # ------------------------------------------------------------------

    async def _maybe_auto_respond(self, alert: dict[str, Any], log_document: dict[str, Any]) -> None:
        log.debug("IPS: _maybe_auto_respond called for alert=%s (sev=%s, action=%s)", 
                 alert.get("alert_id"), alert.get("severity"), alert.get("recommended_action"))
        config = await self.store.get_config()
        if not config.get("auto_response_enabled", False):
            log.debug("IPS: auto_response_enabled is False")
            return

        min_severity = config.get("auto_response_min_severity", "high")
        if self._severity_rank(alert.get("severity", "low")) < self._severity_rank(min_severity):
            log.debug("IPS: severity %s < %s", alert.get("severity"), min_severity)
            return

        action = alert.get("recommended_action")
        if not action or action == "observe":
            log.debug("IPS: no actionable recommendation (%s)", action)
            return

        target = self._extract_ip(log_document) if action == "block_ip" else log_document.get("verified_agent_id")
        if not target:
            log.debug("IPS: no target extracted for %s", action)
            return

        # Redundancy check: if target is already blocked, skip
        if action == "block_ip":
            existing_block = await self.store.get_blocked_ip(target)
            if existing_block and existing_block.get("status") == "active":
                log.debug("IPS: target %s is already blocked; skipping redundant action", target)
                return

        now = datetime.now(UTC)

        # Cooldown check – prevent repeated actions on same target
        cooldown = int(config.get("auto_response_cooldown_seconds", 300))
        last_time = self.last_action.get(target, {}).get(action)
        if last_time and (now - last_time).total_seconds() < cooldown:
            log.debug("IPS cooldown active for target=%s action=%s", target, action)
            return

        # Rate cap – max N actions per hour per target
        max_actions = int(config.get("auto_response_max_actions_per_window", 5))
        window = 3600
        history = self.action_history.setdefault(target, [])
        history = [ts for ts in history if (now - ts).total_seconds() < window]
        self.action_history[target] = history
        if len(history) >= max_actions:
            log.warning("IPS rate cap reached for target=%s – skipping action", target)
            return

        agent_id = log_document.get("verified_agent_id")
        agent_info = await self.store.get_agent(agent_id)
        if not agent_info or not agent_info.get("host"):
            log.warning("IPS: no executor host for agent=%s – cannot push action", agent_id)
            return

        executor_url = f"http://{agent_info['host']}:9001"

        try:
            params = {"ip": target} if action == "block_ip" else {}
            result = await asyncio.get_running_loop().run_in_executor(
                None, self.action_pusher.push, executor_url, action, params
            )
            status = "success" if result.get("status") in {"executed", "accepted"} else "failed"
            log.info("IPS action=%s target=%s status=%s", action, target, status)
        except Exception as exc:
            log.error("ActionPusher failed for action=%s target=%s: %s", action, target, exc)
            status = "failed"

        self.last_action.setdefault(target, {})[action] = now
        self.action_history[target].append(now)

        await self.store.append_audit_event(
            {
                "actor_id": "system",
                "actor_username": "auto_responder",
                "actor_ip": "127.0.0.1",
                "action": f"ips.{action}",
                "target_type": "agent",
                "target_id": agent_id,
                "before": {"alert_id": alert["alert_id"]},
                "after": {"status": status, "target": target},
                "timestamp": now,
            }
        )

        self.events.publish(
            "command.created",
            {
                "command_id": f"AUTO-{alert['alert_id']}",
                "agent_id": agent_id,
                "command_type": action,
                "params": {"ip": target} if action == "block_ip" else {},
                "status": status,
                "created_at": now.isoformat(),
            },
        )

        if status == "success" and action == "block_ip":
            await self.store.create_blocked_ip(
                {
                    "ip": target,
                    "source": "auto_response",
                    "reason": f"Auto-response for alert {alert['alert_id']}",
                    "agent_id": agent_id,
                    "status": "active",
                    "blocked_at": now,
                }
            )
