from __future__ import annotations

import asyncio
from collections import defaultdict
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any

from central.auth import hash_password, random_id
from central.config import (
    ALLOW_MEMORY_STORE,
    DEFAULT_ADMIN_EMAIL,
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_ADMIN_USERNAME,
    DEFAULT_SECURITY_EMAIL,
    DEFAULT_SECURITY_PASSWORD,
    DEFAULT_SECURITY_USERNAME,
    MONGO_DB_NAME,
    MONGO_URI,
    SEEN_BATCH_TTL_SECONDS,
)


class InMemoryStore:
    def __init__(self) -> None:
        self.traffic_history: dict[datetime, int] = {}
        self.attack_history: dict[datetime, int] = {}
        self._lock = asyncio.Lock()
        self.logs: list[dict[str, Any]] = []
        self.raw_logs: list[dict[str, Any]] = []
        self.alerts: list[dict[str, Any]] = []
        self.agents: dict[str, dict[str, Any]] = {}
        self.blocked_ips: dict[str, dict[str, Any]] = {}
        self.audit_trail: list[dict[str, Any]] = []
        self.seen_batches: dict[str, datetime] = {}
        self.counters = defaultdict(int)
        self.users: list[dict[str, Any]] = []
        self.commands: list[dict[str, Any]] = []
        self.config: dict[str, Any] = {}
        self.export_jobs: dict[str, dict[str, Any]] = {}
        self._seed_users()

    async def ensure_indexes(self) -> None:
        return None

    async def check_and_store_batch(self, batch_id: str, agent_id: str) -> bool:
        async with self._lock:
            self._expire_seen_batches()
            if batch_id in self.seen_batches:
                return False
            self.seen_batches[batch_id] = datetime.now(UTC)
            return True

    async def store_log(self, document: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            now = datetime.now(UTC).replace(second=0, microsecond=0)
            self.traffic_history[now] = self.traffic_history.get(now, 0) + 1
            if document.get("detection_result") == "Attack":
                self.attack_history[now] = self.attack_history.get(now, 0) + 1
                
            item = deepcopy(document)
            item["_id"] = len(self.logs) + 1
            self.logs.append(item)
            return item

    def _compute_traffic_stats(self, window_minutes: int = 15) -> list[dict[str, Any]]:
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        cutoff = now - timedelta(minutes=window_minutes)
        for k in list(self.traffic_history.keys()):
            if k < cutoff:
                del self.traffic_history[k]
        for k in list(self.attack_history.keys()):
            if k < cutoff:
                del self.attack_history[k]
        results = []
        for i in range(window_minutes):
            bucket_time = cutoff + timedelta(minutes=i)
            results.append({
                "time": bucket_time.isoformat(),
                "total": self.traffic_history.get(bucket_time, 0),
                "attacks": self.attack_history.get(bucket_time, 0)
            })
        return results

    async def get_traffic_stats(self, window_minutes: int = 15) -> list[dict[str, Any]]:
        async with self._lock:
            return self._compute_traffic_stats(window_minutes)

    async def store_raw_log(self, document: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            item = deepcopy(document)
            item["raw_log_id"] = item.get("raw_log_id") or random_id("RAW")
            item["_id"] = len(self.raw_logs) + 1
            self.raw_logs.append(item)
            return item

    async def list_logs(
        self,
        *,
        agent_id: str | None = None,
        log_type: str | None = None,
        detection_result: str | None = None,
        severity: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        async with self._lock:
            rows = list(self.logs)
            if agent_id:
                rows = [row for row in rows if row.get("verified_agent_id") == agent_id]
            if log_type:
                rows = [row for row in rows if row.get("log_type") == log_type]
            if detection_result:
                rows = [row for row in rows if row.get("detection_result") == detection_result]
            if severity:
                rows = [row for row in rows if row.get("severity") == severity]
            if from_time:
                rows = [row for row in rows if (row.get("received_at") or datetime.now(UTC)) >= from_time]
            if to_time:
                rows = [row for row in rows if (row.get("received_at") or datetime.now(UTC)) <= to_time]
            if query:
                lowered = query.lower()
                rows = [
                    row for row in rows
                    if lowered in str(row.get("log_data", "")).lower()
                    or lowered in str(row.get("verified_agent_id", "")).lower()
                    or lowered in str(row.get("detection_result", "")).lower()
                    or lowered in str(row.get("severity", "")).lower()
                ]
            rows.sort(key=lambda item: item.get("received_at", datetime.now(UTC)), reverse=True)
            return deepcopy(rows[:limit])

    async def get_raw_log(self, raw_log_id: str) -> dict[str, Any] | None:
        async with self._lock:
            for row in self.raw_logs:
                if row.get("raw_log_id") == raw_log_id:
                    return deepcopy(row)
            return None

    async def list_raw_logs(
        self,
        *,
        agent_id: str | None = None,
        log_type: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        async with self._lock:
            rows = list(self.raw_logs)
            if agent_id:
                rows = [row for row in rows if row.get("agent_id") == agent_id]
            if log_type:
                rows = [row for row in rows if row.get("log_type") == log_type]
            if from_time:
                rows = [row for row in rows if (row.get("received_at") or datetime.now(UTC)) >= from_time]
            if to_time:
                rows = [row for row in rows if (row.get("received_at") or datetime.now(UTC)) <= to_time]
            if query:
                lowered = query.lower()
                rows = [
                    row for row in rows
                    if lowered in str(row.get("raw_message", "")).lower()
                    or lowered in str(row.get("agent_id", "")).lower()
                ]
            rows.sort(key=lambda item: item.get("received_at", datetime.now(UTC)), reverse=True)
            return deepcopy(rows[:limit])

    async def store_alert(self, document: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            item = deepcopy(document)
            self.counters["alert"] += 1
            item["alert_id"] = f"ALT-{datetime.now(UTC):%Y%m%d}-{self.counters['alert']:05d}"
            self.alerts.append(item)
            return item

    async def upsert_agent(self, agent_id: str, document: dict[str, Any]) -> None:
        async with self._lock:
            current = self.agents.get(agent_id, {})
            merged = deepcopy(current)
            merged.update(deepcopy(document))
            self.agents[agent_id] = merged

    async def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        assigned_to: str | None = None,
        agent_id: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        query: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        async with self._lock:
            rows = list(self.alerts)
            if status:
                rows = [row for row in rows if row.get("status") == status]
            if severity:
                rows = [row for row in rows if row.get("severity") == severity]
            if assigned_to:
                rows = [row for row in rows if row.get("assigned_to") == assigned_to]
            if agent_id:
                rows = [row for row in rows if row.get("agent_id") == agent_id]
            if from_time:
                rows = [row for row in rows if (row.get("created_at") or datetime.now(UTC)) >= from_time]
            if to_time:
                rows = [row for row in rows if (row.get("created_at") or datetime.now(UTC)) <= to_time]
            if query:
                lowered = query.lower()
                rows = [
                    row for row in rows
                    if lowered in str(row.get("title", "")).lower()
                    or lowered in str(row.get("description", "")).lower()
                    or lowered in str(row.get("status", "")).lower()
                ]
            rows.sort(key=lambda item: (item.get("threat_score", 0), item["created_at"]), reverse=True)
            return deepcopy(rows[:limit])

    async def update_alert(self, alert_id: str, status: str, notes: str | None, actor: str) -> dict[str, Any] | None:
        async with self._lock:
            for alert in self.alerts:
                if alert["alert_id"] == alert_id:
                    alert["status"] = status
                    alert["updated_at"] = datetime.now(UTC)
                    alert["last_action_by"] = actor
                    if notes:
                        alert["notes"] = notes
                    return deepcopy(alert)
            return None

    async def list_agents(self) -> list[dict[str, Any]]:
        async with self._lock:
            return deepcopy(list(self.agents.values()))

    async def register_agent(self, document: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            current = deepcopy(self.agents.get(document["agent_id"], {}))
            current.update(deepcopy(document))
            self.agents[document["agent_id"]] = current
            return deepcopy(current)

    async def revoke_agent(self, agent_id: str, reason: str | None = None) -> dict[str, Any] | None:
        async with self._lock:
            agent = self.agents.get(agent_id)
            if not agent:
                return None
            agent["status"] = "revoked"
            agent["revoked_at"] = datetime.now(UTC)
            agent["revocation_reason"] = reason
            return deepcopy(agent)

    async def rotate_agent_secret(self, agent_id: str) -> dict[str, Any] | None:
        async with self._lock:
            agent = self.agents.get(agent_id)
            if not agent:
                return None
            agent["agent_secret"] = random_id("agtsec")
            agent["secret_rotated_at"] = datetime.now(UTC)
            return deepcopy(agent)

    async def append_audit_event(self, document: dict[str, Any]) -> None:
        async with self._lock:
            self.audit_trail.append(deepcopy(document))

    async def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        async with self._lock:
            data = self.agents.get(agent_id)
            return deepcopy(data) if data else None

    async def list_audit_events(self) -> list[dict[str, Any]]:
        async with self._lock:
            return deepcopy(sorted(self.audit_trail, key=lambda item: item["timestamp"], reverse=True))

    async def create_user(self, document: dict[str, Any]) -> None:
        async with self._lock:
            self.users.append(deepcopy(document))

    async def update_user(self, username: str, updates: dict[str, Any]) -> None:
        async with self._lock:
            for user in self.users:
                if user["username"] == username:
                    user.update(deepcopy(updates))
                    return

    async def deactivate_user(self, username: str) -> dict[str, Any] | None:
        async with self._lock:
            for user in self.users:
                if user["username"] == username:
                    user["is_active"] = False
                    user["updated_at"] = datetime.now(UTC)
                    return deepcopy(user)
            return None

    async def list_users(self) -> list[dict[str, Any]]:
        async with self._lock:
            return deepcopy(self.users)

    async def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        async with self._lock:
            for user in self.users:
                if user["username"] == username:
                    return deepcopy(user)
            return None

    async def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        async with self._lock:
            for user in self.users:
                if user.get("email") == email:
                    return deepcopy(user)
            return None

    async def update_user(self, username: str, document: dict[str, Any]) -> None:
        async with self._lock:
            for user in self.users:
                if user["username"] == username:
                    user.update(deepcopy(document))
                    return

    async def create_command(self, document: dict[str, Any]) -> None:
        async with self._lock:
            self.commands.append(deepcopy(document))

    async def list_commands(
        self,
        *,
        agent_id: str | None = None,
        status: str | None = None,
        command_type: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        async with self._lock:
            rows = list(self.commands)
            if agent_id:
                rows = [row for row in rows if row.get("agent_id") == agent_id]
            if status:
                rows = [row for row in rows if row.get("status") == status]
            if command_type:
                rows = [row for row in rows if row.get("command_type") == command_type]
            rows.sort(key=lambda item: item["created_at"], reverse=True)
            return deepcopy(rows[:limit])

    async def create_blocked_ip(self, document: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            item = deepcopy(document)
            item["ip"] = item["ip"].strip()
            self.blocked_ips[item["ip"]] = item
            return deepcopy(item)

    async def remove_blocked_ip(self, ip: str, released_by: str | None = None, reason: str | None = None) -> dict[str, Any] | None:
        async with self._lock:
            entry = self.blocked_ips.get(ip)
            if not entry:
                return None
            entry["status"] = "released"
            entry["released_at"] = datetime.now(UTC)
            entry["released_by"] = released_by
            entry["release_reason"] = reason
            return deepcopy(entry)

    async def list_blocked_ips(self, *, status: str = "active") -> list[dict[str, Any]]:
        async with self._lock:
            rows = list(self.blocked_ips.values())
            if status:
                rows = [row for row in rows if row.get("status") == status]
            rows.sort(key=lambda item: item.get("blocked_at", datetime.now(UTC)), reverse=True)
            return deepcopy(rows)

    async def get_blocked_ip(self, ip: str) -> dict[str, Any] | None:
        async with self._lock:
            entry = self.blocked_ips.get(ip)
            return deepcopy(entry) if entry else None

    async def list_blocked_ips(self, *, status: str = "active") -> list[dict[str, Any]]:
        async with self._lock:
            rows = list(self.blocked_ips.values())
            if status:
                rows = [row for row in rows if row.get("status", "active") == status]
            rows.sort(key=lambda item: item.get("blocked_at", datetime.now(UTC)), reverse=True)
            return deepcopy(rows)

    async def get_blocked_ip(self, ip: str) -> dict[str, Any] | None:
        async with self._lock:
            entry = self.blocked_ips.get(ip)
            return deepcopy(entry) if entry else None

    async def create_export_job(self, document: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            self.export_jobs[document["job_id"]] = deepcopy(document)
            return deepcopy(document)

    async def update_export_job(self, job_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        async with self._lock:
            job = self.export_jobs.get(job_id)
            if not job:
                return None
            job.update(deepcopy(updates))
            return deepcopy(job)

    async def get_export_job(self, job_id: str) -> dict[str, Any] | None:
        async with self._lock:
            job = self.export_jobs.get(job_id)
            return deepcopy(job) if job else None

    async def get_stats(self) -> dict[str, Any]:
        async with self._lock:
            total_logs = len(self.logs)
            attack_count = sum(1 for row in self.logs if row.get("detection_result") == "Attack")
            suspicious_count = sum(1 for row in self.logs if row.get("detection_result") == "Suspicious")
            alerts_count = len([row for row in self.alerts if row.get("status") not in {"resolved", "false_positive"}])
            blocked_ips_count = len([row for row in self.blocked_ips.values() if row.get("status", "active") == "active"])
            active_cutoff = datetime.now(UTC) - timedelta(minutes=5)
            active_agents = sum(1 for agent in self.agents.values() if (agent.get("last_heartbeat") or datetime.min.replace(tzinfo=UTC)) >= active_cutoff and agent.get("status") not in {"revoked", "offline"})
            logs_by_type: dict[str, int] = defaultdict(int)
            for row in self.logs:
                logs_by_type[str(row.get("log_type") or "unknown")] += 1
            anomaly_count = attack_count + suspicious_count
            detection_rate = round(anomaly_count / total_logs, 4) if total_logs else 0.0
            anomaly_rate = round(suspicious_count / total_logs, 4) if total_logs else 0.0
            traffic = self._compute_traffic_stats(15)
            return {
                "total_logs": total_logs,
                "alerts_count": alerts_count,
                "attack_count": attack_count,
                "blocked_ips_count": blocked_ips_count,
                "active_agents": active_agents,
                "detection_rate": detection_rate,
                "logs_by_type": dict(logs_by_type),
                "anomaly_rate": anomaly_rate,
                "suspicious_count": suspicious_count,
                "traffic": traffic,
            }

    async def clear_logs(self) -> dict[str, int]:
        async with self._lock:
            counts = {"logs": len(self.logs), "raw_logs": len(self.raw_logs), "alerts": len(self.alerts)}
            self.logs = []
            self.raw_logs = []
            self.alerts = []
            return counts

    async def get_config(self) -> dict[str, Any]:
        async with self._lock:
            return deepcopy(self.config)

    async def set_config(self, document: dict[str, Any]) -> None:
        async with self._lock:
            self.config = deepcopy(document)

    def _expire_seen_batches(self) -> None:
        cutoff = datetime.now(UTC) - timedelta(seconds=SEEN_BATCH_TTL_SECONDS)
        expired = [batch_id for batch_id, created_at in self.seen_batches.items() if created_at < cutoff]
        for batch_id in expired:
            self.seen_batches.pop(batch_id, None)

    def _seed_users(self) -> None:
        self.users = [
            {
                "user_id": random_id("USR"),
                "username": DEFAULT_ADMIN_USERNAME,
                "password_hash": hash_password(DEFAULT_ADMIN_PASSWORD),
                "role": "admin",
                "full_name": "SLAID Admin",
                "email": DEFAULT_ADMIN_EMAIL,
                "is_active": True,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
                "last_login": None,
            },
            {
                "user_id": random_id("USR"),
                "username": DEFAULT_SECURITY_USERNAME,
                "password_hash": hash_password(DEFAULT_SECURITY_PASSWORD),
                "role": "security_user",
                "full_name": "SLAID Security",
                "email": DEFAULT_SECURITY_EMAIL,
                "is_active": True,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
                "last_login": None,
            },
        ]


class MongoStore:
    def __init__(self) -> None:
        self.traffic_history: dict[datetime, int] = {}
        self.attack_history: dict[datetime, int] = {}
        from motor.motor_asyncio import AsyncIOMotorClient

        self.client = AsyncIOMotorClient(MONGO_URI)
        self.db = self.client[MONGO_DB_NAME]

    async def ensure_indexes(self) -> None:
        from pymongo import ASCENDING, DESCENDING

        await self.db.logs.create_index([("verified_agent_id", ASCENDING), ("timestamp", DESCENDING)])
        await self.db.logs.create_index([("received_at", DESCENDING)])
        await self.db.logs.create_index([("detection_result", ASCENDING), ("received_at", DESCENDING)])
        await self.db.logs.create_index([("log_type", ASCENDING), ("timestamp", DESCENDING)])
        await self.db.logs.create_index([("severity", ASCENDING), ("received_at", DESCENDING)])
        await self.db.raw_logs.create_index([("agent_id", ASCENDING), ("received_at", DESCENDING)])
        await self.db.raw_logs.create_index([("raw_log_id", ASCENDING)], unique=True)
        await self.db.alerts.create_index([("status", ASCENDING), ("created_at", DESCENDING)])
        await self.db.alerts.create_index([("agent_id", ASCENDING), ("created_at", DESCENDING)])
        await self.db.alerts.create_index([("severity", ASCENDING), ("status", ASCENDING)])
        await self.db.alerts.create_index([("assigned_to", ASCENDING), ("status", ASCENDING)])
        await self.db.blocked_ips.create_index([("ip", ASCENDING)], unique=True)
        await self.db.blocked_ips.create_index([("status", ASCENDING), ("blocked_at", DESCENDING)])
        await self.db.seen_batches.create_index("created_at", expireAfterSeconds=SEEN_BATCH_TTL_SECONDS)
        await self.db.seen_batches.create_index("batch_id", unique=True)
        await self.db.users.create_index("username", unique=True)
        await self.db.audit_trail.create_index([("timestamp", DESCENDING)])
        await self.db.commands.create_index([("created_at", DESCENDING)])
        await self.db.export_jobs.create_index([("job_id", ASCENDING)], unique=True)
        await self._seed_users()

    async def check_and_store_batch(self, batch_id: str, agent_id: str) -> bool:
        created_at = datetime.now(UTC)
        existing = await self.db.seen_batches.find_one({"batch_id": batch_id})
        if existing:
            return False
        await self.db.seen_batches.insert_one(
            {"batch_id": batch_id, "agent_id": agent_id, "created_at": created_at}
        )
        return True

    async def store_log(self, document: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        self.traffic_history[now] = self.traffic_history.get(now, 0) + 1
        if document.get("detection_result") == "Attack":
            self.attack_history[now] = self.attack_history.get(now, 0) + 1
            
        result = await self.db.logs.insert_one(document)
        stored = dict(document)
        stored["_id"] = result.inserted_id
        return stored

    async def get_traffic_stats(self, window_minutes: int = 15) -> list[dict[str, Any]]:
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        cutoff = now - timedelta(minutes=window_minutes)
        for k in list(self.traffic_history.keys()):
            if k < cutoff:
                del self.traffic_history[k]
        for k in list(self.attack_history.keys()):
            if k < cutoff:
                del self.attack_history[k]
        results = []
        for i in range(window_minutes):
            bucket_time = cutoff + timedelta(minutes=i)
            results.append({
                "time": bucket_time.isoformat(),
                "total": self.traffic_history.get(bucket_time, 0),
                "attacks": self.attack_history.get(bucket_time, 0)
            })
        return results

    async def store_raw_log(self, document: dict[str, Any]) -> dict[str, Any]:
        payload = dict(document)
        payload["raw_log_id"] = payload.get("raw_log_id") or random_id("RAW")
        await self.db.raw_logs.insert_one(payload)
        return payload

    async def list_logs(
        self,
        *,
        agent_id: str | None = None,
        log_type: str | None = None,
        detection_result: str | None = None,
        severity: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        mongo_query: dict[str, Any] = {}
        if agent_id:
            mongo_query["verified_agent_id"] = agent_id
        if log_type:
            mongo_query["log_type"] = log_type
        if detection_result:
            mongo_query["detection_result"] = detection_result
        if severity:
            mongo_query["severity"] = severity
        if from_time or to_time:
            mongo_query["received_at"] = {}
            if from_time:
                mongo_query["received_at"]["$gte"] = from_time
            if to_time:
                mongo_query["received_at"]["$lte"] = to_time
        if query:
            mongo_query["$or"] = [
                {"verified_agent_id": {"$regex": query, "$options": "i"}},
                {"detection_result": {"$regex": query, "$options": "i"}},
                {"severity": {"$regex": query, "$options": "i"}},
                {"log_data.raw_message": {"$regex": query, "$options": "i"}},
            ]
        return await self.db.logs.find(mongo_query).sort("received_at", -1).to_list(length=limit)

    async def get_raw_log(self, raw_log_id: str) -> dict[str, Any] | None:
        return await self.db.raw_logs.find_one({"raw_log_id": raw_log_id})

    async def list_raw_logs(
        self,
        *,
        agent_id: str | None = None,
        log_type: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        mongo_query: dict[str, Any] = {}
        if agent_id:
            mongo_query["agent_id"] = agent_id
        if log_type:
            mongo_query["log_type"] = log_type
        if from_time or to_time:
            mongo_query["received_at"] = {}
            if from_time:
                mongo_query["received_at"]["$gte"] = from_time
            if to_time:
                mongo_query["received_at"]["$lte"] = to_time
        if query:
            mongo_query["$or"] = [
                {"agent_id": {"$regex": query, "$options": "i"}},
                {"raw_message": {"$regex": query, "$options": "i"}},
            ]
        return await self.db.raw_logs.find(mongo_query).sort("received_at", -1).to_list(length=limit)

    async def store_alert(self, document: dict[str, Any]) -> dict[str, Any]:
        counter = await self.db.counters.find_one_and_update(
            {"_id": "alert"},
            {"$inc": {"value": 1}},
            upsert=True,
            return_document=True,
        )
        seq = int((counter or {}).get("value", 1))
        payload = dict(document)
        payload["alert_id"] = f"ALT-{datetime.now(UTC):%Y%m%d}-{seq:05d}"
        await self.db.alerts.insert_one(payload)
        return payload

    async def upsert_agent(self, agent_id: str, document: dict[str, Any]) -> None:
        await self.db.agents.update_one({"agent_id": agent_id}, {"$set": document}, upsert=True)

    async def list_alerts(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        assigned_to: str | None = None,
        agent_id: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        query: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        mongo_query: dict[str, Any] = {}
        if status:
            mongo_query["status"] = status
        if severity:
            mongo_query["severity"] = severity
        if assigned_to:
            mongo_query["assigned_to"] = assigned_to
        if agent_id:
            mongo_query["agent_id"] = agent_id
        if from_time or to_time:
            mongo_query["created_at"] = {}
            if from_time:
                mongo_query["created_at"]["$gte"] = from_time
            if to_time:
                mongo_query["created_at"]["$lte"] = to_time
        if query:
            mongo_query["$or"] = [
                {"title": {"$regex": query, "$options": "i"}},
                {"description": {"$regex": query, "$options": "i"}},
                {"status": {"$regex": query, "$options": "i"}},
            ]
        return await self.db.alerts.find(mongo_query).sort([("threat_score", -1), ("created_at", -1)]).to_list(length=limit)

    async def update_alert(self, alert_id: str, status: str, notes: str | None, actor: str) -> dict[str, Any] | None:
        updates = {
            "status": status,
            "updated_at": datetime.now(UTC),
            "last_action_by": actor,
        }
        if notes:
            updates["notes"] = notes
        await self.db.alerts.update_one({"alert_id": alert_id}, {"$set": updates})
        return await self.db.alerts.find_one({"alert_id": alert_id})

    async def list_agents(self) -> list[dict[str, Any]]:
        return await self.db.agents.find().to_list(length=500)

    async def register_agent(self, document: dict[str, Any]) -> dict[str, Any]:
        await self.db.agents.update_one({"agent_id": document["agent_id"]}, {"$set": document}, upsert=True)
        return await self.db.agents.find_one({"agent_id": document["agent_id"]})

    async def revoke_agent(self, agent_id: str, reason: str | None = None) -> dict[str, Any] | None:
        await self.db.agents.update_one(
            {"agent_id": agent_id},
            {"$set": {"status": "revoked", "revoked_at": datetime.now(UTC), "revocation_reason": reason}},
        )
        return await self.db.agents.find_one({"agent_id": agent_id})

    async def rotate_agent_secret(self, agent_id: str) -> dict[str, Any] | None:
        secret = random_id("agtsec")
        await self.db.agents.update_one(
            {"agent_id": agent_id},
            {"$set": {"agent_secret": secret, "secret_rotated_at": datetime.now(UTC)}},
        )
        return await self.db.agents.find_one({"agent_id": agent_id})

    async def append_audit_event(self, document: dict[str, Any]) -> None:
        await self.db.audit_trail.insert_one(document)

    async def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        return await self.db.agents.find_one({"agent_id": agent_id})

    async def list_audit_events(self) -> list[dict[str, Any]]:
        return await self.db.audit_trail.find().sort("timestamp", -1).to_list(length=500)

    async def create_user(self, document: dict[str, Any]) -> None:
        await self.db.users.insert_one(document)

    async def update_user(self, username: str, updates: dict[str, Any]) -> None:
        await self.db.users.update_one({"username": username}, {"$set": updates})

    async def deactivate_user(self, username: str) -> dict[str, Any] | None:
        await self.db.users.update_one(
            {"username": username},
            {"$set": {"is_active": False, "updated_at": datetime.now(UTC)}},
        )
        return await self.db.users.find_one({"username": username})

    async def list_users(self) -> list[dict[str, Any]]:
        return await self.db.users.find().to_list(length=200)

    async def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        return await self.db.users.find_one({"username": username})

    async def create_command(self, document: dict[str, Any]) -> None:
        await self.db.commands.insert_one(document)

    async def list_commands(
        self,
        *,
        agent_id: str | None = None,
        status: str | None = None,
        command_type: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        mongo_query: dict[str, Any] = {}
        if agent_id:
            mongo_query["agent_id"] = agent_id
        if status:
            mongo_query["status"] = status
        if command_type:
            mongo_query["command_type"] = command_type
        return await self.db.commands.find(mongo_query).sort("created_at", -1).to_list(length=limit)

    async def create_blocked_ip(self, document: dict[str, Any]) -> dict[str, Any]:
        await self.db.blocked_ips.update_one({"ip": document["ip"]}, {"$set": document}, upsert=True)
        return await self.db.blocked_ips.find_one({"ip": document["ip"]})

    async def remove_blocked_ip(self, ip: str, released_by: str | None = None, reason: str | None = None) -> dict[str, Any] | None:
        await self.db.blocked_ips.update_one(
            {"ip": ip},
            {"$set": {"status": "released", "released_at": datetime.now(UTC), "released_by": released_by, "release_reason": reason}},
        )
        return await self.db.blocked_ips.find_one({"ip": ip})

    async def list_blocked_ips(self, *, status: str = "active") -> list[dict[str, Any]]:
        mongo_query: dict[str, Any] = {}
        if status:
            mongo_query["status"] = status
        return await self.db.blocked_ips.find(mongo_query).sort("blocked_at", -1).to_list(length=500)

    async def get_blocked_ip(self, ip: str) -> dict[str, Any] | None:
        return await self.db.blocked_ips.find_one({"ip": ip})

    async def create_export_job(self, document: dict[str, Any]) -> dict[str, Any]:
        await self.db.export_jobs.insert_one(document)
        return document

    async def update_export_job(self, job_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        await self.db.export_jobs.update_one({"job_id": job_id}, {"$set": updates})
        return await self.db.export_jobs.find_one({"job_id": job_id})

    async def get_export_job(self, job_id: str) -> dict[str, Any] | None:
        return await self.db.export_jobs.find_one({"job_id": job_id})

    async def get_stats(self) -> dict[str, Any]:
        traffic = await self.get_traffic_stats(15)
        total_logs = await self.db.logs.count_documents({})
        attack_count = await self.db.logs.count_documents({"detection_result": "Attack"})
        suspicious_count = await self.db.logs.count_documents({"detection_result": "Suspicious"})
        alerts_count = await self.db.alerts.count_documents({"status": {"$nin": ["resolved", "false_positive"]}})
        blocked_ips_count = await self.db.blocked_ips.count_documents({"status": "active"})
        active_cutoff = datetime.now(UTC) - timedelta(minutes=5)
        active_agents = await self.db.agents.count_documents({"last_heartbeat": {"$gte": active_cutoff}, "status": {"$nin": ["revoked", "offline"]}})
        pipeline = [
            {"$group": {"_id": "$log_type", "count": {"$sum": 1}}},
        ]
        logs_by_type = {row["_id"] or "unknown": row["count"] async for row in self.db.logs.aggregate(pipeline)}
        anomaly_count = attack_count + suspicious_count
        detection_rate = round(anomaly_count / total_logs, 4) if total_logs else 0.0
        anomaly_rate = round(suspicious_count / total_logs, 4) if total_logs else 0.0
        return {
            "total_logs": total_logs,
            "alerts_count": alerts_count,
            "attack_count": attack_count,
            "blocked_ips_count": blocked_ips_count,
            "active_agents": active_agents,
            "detection_rate": detection_rate,
            "logs_by_type": logs_by_type,
            "anomaly_rate": anomaly_rate,
            "suspicious_count": suspicious_count,
            "traffic": traffic,
        }

    async def clear_logs(self) -> dict[str, int]:
        log_count = await self.db.logs.count_documents({})
        raw_count = await self.db.raw_logs.count_documents({})
        alert_count = await self.db.alerts.count_documents({})
        await self.db.logs.delete_many({})
        await self.db.raw_logs.delete_many({})
        await self.db.alerts.delete_many({})
        return {"logs": log_count, "raw_logs": raw_count, "alerts": alert_count}

    async def get_config(self) -> dict[str, Any]:
        return await self.db.config.find_one({"_id": "runtime"}) or {}

    async def set_config(self, document: dict[str, Any]) -> None:
        await self.db.config.update_one({"_id": "runtime"}, {"$set": {"_id": "runtime", **document}}, upsert=True)

    async def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        return await self.db.users.find_one({"username": username})

    async def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        return await self.db.users.find_one({"email": email})

    async def update_user(self, username: str, document: dict[str, Any]) -> None:
        await self.db.users.update_one({"username": username}, {"$set": document})

    async def _seed_users(self) -> None:
        seeds = [
            {
                "user_id": random_id("USR"),
                "username": DEFAULT_ADMIN_USERNAME,
                "password_hash": hash_password(DEFAULT_ADMIN_PASSWORD),
                "role": "admin",
                "full_name": "SLAID Admin",
                "email": DEFAULT_ADMIN_EMAIL,
                "is_active": True,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
                "last_login": None,
            },
            {
                "user_id": random_id("USR"),
                "username": DEFAULT_SECURITY_USERNAME,
                "password_hash": hash_password(DEFAULT_SECURITY_PASSWORD),
                "role": "security_user",
                "full_name": "SLAID Security",
                "email": DEFAULT_SECURITY_EMAIL,
                "is_active": True,
                "created_at": datetime.now(UTC),
                "updated_at": datetime.now(UTC),
                "last_login": None,
            },
        ]
        for user in seeds:
            await self.db.users.update_one(
                {"username": user["username"]},
                {"$setOnInsert": user},
                upsert=True,
            )



import logging as _logging

_store_log = _logging.getLogger("slaid.central.store")

_MONGO_CONNECT_TIMEOUT_MS = 5_000  # 5 s per attempt
_MONGO_RETRY_ATTEMPTS = 5
_MONGO_RETRY_DELAY_SECONDS = 2


def build_store() -> "InMemoryStore | MongoStore":
    """
    Production store factory.

    Priority:
      1. If SLAID_ALLOW_MEMORY_STORE=true → InMemoryStore (dev/test mode).
      2. Otherwise attempt MongoDB (with retry + timeout).
      3. If MongoDB is unavailable AND SLAID_ALLOW_MEMORY_STORE=true → warn + fallback.
      4. If MongoDB is unavailable AND SLAID_ALLOW_MEMORY_STORE=false → raise RuntimeError.
    """
    if ALLOW_MEMORY_STORE:
        _store_log.info("Using InMemoryStore (SLAID_ALLOW_MEMORY_STORE=true) – data will NOT persist across restarts.")
        return InMemoryStore()

    # Try MongoDB with timeout + retry
    last_exc: Exception | None = None
    for attempt in range(1, _MONGO_RETRY_ATTEMPTS + 1):
        try:
            import pymongo
            client = pymongo.MongoClient(
                MONGO_URI,
                serverSelectionTimeoutMS=_MONGO_CONNECT_TIMEOUT_MS,
                connectTimeoutMS=_MONGO_CONNECT_TIMEOUT_MS,
            )
            # Force a real connection attempt
            client.admin.command("ping")
            client.close()
            _store_log.info("MongoDB available at %s – using MongoStore.", MONGO_URI)
            return MongoStore()
        except Exception as exc:
            last_exc = exc
            _store_log.warning(
                "MongoDB connection attempt %d/%d failed at %s: %s",
                attempt, _MONGO_RETRY_ATTEMPTS, MONGO_URI, exc,
            )
            if attempt < _MONGO_RETRY_ATTEMPTS:
                import time
                time.sleep(_MONGO_RETRY_DELAY_SECONDS)

    # MongoDB unavailable
    if ALLOW_MEMORY_STORE:
        _store_log.error(
            "⚠️  MongoDB at %s is unreachable after %d attempts. "
            "FALLING BACK to InMemoryStore because SLAID_ALLOW_MEMORY_STORE=true.",
            MONGO_URI, _MONGO_RETRY_ATTEMPTS
        )
        return InMemoryStore()

    _store_log.error(
        "⚠️  MongoDB at %s is unreachable after %d attempts. "
        "System will not start without a database. "
        "Fix the database connection for production, or set SLAID_ALLOW_MEMORY_STORE=true for testing.",
        MONGO_URI,
        _MONGO_RETRY_ATTEMPTS,
    )
    raise RuntimeError(
        f"Cannot connect to MongoDB at {MONGO_URI}. "
        "Ensure MongoDB is running or enable memory fallback."
    ) from last_exc

