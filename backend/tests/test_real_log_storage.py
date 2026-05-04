import unittest
from datetime import timedelta

from api.routes import get_stats, ingest_logs, register_agent
from api.schemas import AgentRegisterRequest, IngestLogEvent, IngestLogsRequest
from database.db import SessionLocal, engine as db_engine, init_db
from database.models import AgentStatus, BlockedIP, Command, LogEntry, LoginLockout, RawLog, User
from engine.central_engine import engine as central_engine
import engine.central_engine as central_engine_module
from utils.time import utc_now


def reset_db():
    init_db()
    session = SessionLocal()
    try:
        for model in (Command, RawLog, BlockedIP, LoginLockout, LogEntry, AgentStatus):
            session.query(model).delete()
        session.commit()
    finally:
        session.close()


class RealLogStorageTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.db = SessionLocal()
        self.security_user = self.db.query(User).filter(User.role == "security").first()

    def tearDown(self):
        self.db.close()
        db_engine.dispose()

    def test_raw_logs_are_not_pruned_when_retention_is_disabled(self):
        original_retention = central_engine_module.RAW_LOG_RETENTION_MINUTES
        central_engine_module.RAW_LOG_RETENTION_MINUTES = 0
        try:
            raw_log = RawLog(
                agent_name="host-a",
                host="host-a",
                log_type="auth",
                source="/var/log/auth.log",
                source_timestamp="Apr 22 10:00:00",
                ip="203.0.113.44",
                content="Apr 22 10:00:00 host sshd[1]: Failed password",
                content_hash="raw-keep",
                processed=True,
                received_at=utc_now() - timedelta(days=2),
            )
            self.db.add(raw_log)
            self.db.commit()

            central_engine._prune_raw_logs(self.db)
            self.db.commit()

            self.assertEqual(self.db.query(RawLog).count(), 1)
        finally:
            central_engine_module.RAW_LOG_RETENTION_MINUTES = original_retention

    def test_stats_include_extra_log_types_from_real_hosts(self):
        registration = register_agent(
            AgentRegisterRequest(
                name="kernel-agent",
                host="edge-host",
                role="log_collector",
                token="slaid-demo-token",
                agent_secret="kernel-secret",
            ),
            self.db,
        )

        response = ingest_logs(
            IngestLogsRequest(
                agent_name="kernel-agent",
                host="edge-host",
                token=registration.agent_secret or "kernel-secret",
                logs=[
                    IngestLogEvent(
                        log_type="kernel",
                        source="journal:kernel",
                        content="Apr 22 10:14:00 edge-host kernel: segfault at 0 ip 00007f",
                        content_hash="kernel-1",
                    ),
                ],
            ),
            self.db,
        )

        self.assertEqual(response.accepted, 1)
        stats = get_stats(self.db, self.security_user)
        self.assertEqual(stats.logs_by_type["kernel"], 1)


if __name__ == "__main__":
    unittest.main()
