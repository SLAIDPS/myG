import unittest

from api.routes import (
    heartbeat_agent,
    ingest_logs,
    register_agent,
    submit_command_result,
    poll_commands,
    create_command,
)
from api.schemas import (
    AgentRegisterRequest,
    AgentHeartbeatRequest,
    CommandCreateRequest,
    CommandResultRequest,
    IngestLogEvent,
    IngestLogsRequest,
)
from database.db import SessionLocal, init_db, engine
from database.models import AgentStatus, Command, LogEntry, RawLog, BlockedIP, LoginLockout, User


def reset_db():
    init_db()
    session = SessionLocal()
    try:
        for model in (Command, RawLog, BlockedIP, LoginLockout, LogEntry, AgentStatus):
            session.query(model).delete()
        session.commit()
    finally:
        session.close()


class StackFlowTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.db = SessionLocal()
        self.admin_user = self.db.query(User).filter(User.role == "admin").first()

    def tearDown(self):
        self.db.close()
        engine.dispose()

    def test_stack_flow(self):
        register_agent(
            AgentRegisterRequest(
                name="flow-agent",
                host="stack-host",
                role="log_collector",
                token="slaid-demo-token",
                agent_secret="flow-secret",
            ),
            self.db,
        )

        heartbeat_agent(
            "flow-agent",
            AgentHeartbeatRequest(token="flow-secret", host="stack-host", events_proc=5),
            self.db,
        )

        ingest_response = ingest_logs(
            IngestLogsRequest(
                agent_name="flow-agent",
                host="stack-host",
                token="flow-secret",
                logs=[
                    IngestLogEvent(
                        log_type="web", source="/dev/null", content="test", content_hash="flow-1"
                    ),
                ],
            ),
            self.db,
        )
        self.assertEqual(ingest_response.accepted, 1)

        command = create_command(
            CommandCreateRequest(
                agent_name="flow-agent",
                action="block_ip",
                target="203.0.113.101",
                reason="test escalation",
                created_by="stack",
                source="stack",
            ),
            self.db,
            self.admin_user,
        )
        self.assertTrue(command.correlation_id)

        dispatched = poll_commands("flow-agent", "flow-secret", self.db)
        self.assertTrue(dispatched)
        self.assertTrue(dispatched[0].lock_token)

        result = submit_command_result(
            "flow-agent",
            CommandResultRequest(
                token="flow-secret",
                command_id=command.id,
                success=True,
                lock_token=dispatched[0].lock_token,
            ),
            self.db,
        )
        self.assertEqual(result.status, "completed")
