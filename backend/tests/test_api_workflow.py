import unittest
from datetime import timedelta

from api.routes import (
    block_ip,
    create_command,
    clear_logs,
    export_agents,
    export_alerts,
    export_blocked_ips,
    export_commands,
    export_logs,
    get_agents,
    get_alerts,
    get_audit_events,
    get_blocked_ips,
    get_commands,
    get_health,
    get_logs,
    export_raw_logs,
    get_raw_logs,
    get_stats,
    heartbeat_agent,
    ingest_logs,
    login_user,
    logout_user,
    get_current_user,
    revoke_agent,
    rotate_agent_secret,
    poll_commands,
    register_agent,
    review_alert,
    submit_command_result,
)
from engine.central_engine import engine as central_engine
from api.schemas import (
    AgentHeartbeatRequest,
    AgentRegisterRequest,
    AlertReviewRequest,
    BlockIPRequest,
    CommandCreateRequest,
    CommandResultRequest,
    AgentRevokeRequest,
    IngestLogEvent,
    IngestLogsRequest,
    LoginRequest,
)
from database.db import SessionLocal, engine as db_engine, init_db
from database.models import AgentStatus, BlockedIP, Command, LogEntry, LoginLockout, RawLog, User
from config import DEFAULT_ADMIN_PASSWORD, SESSION_COOKIE_NAME
from utils.time import utc_now
from utils.security import verify_password
from fastapi import HTTPException, Response


def reset_db():
    init_db()
    session = SessionLocal()
    try:
        session.query(Command).delete()
        session.query(RawLog).delete()
        session.query(BlockedIP).delete()
        session.query(LoginLockout).delete()
        session.query(LogEntry).delete()
        session.query(AgentStatus).delete()
        session.commit()
    finally:
        session.close()


class ApiWorkflowTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.db = SessionLocal()
        self.admin_user = self.db.query(User).filter(User.role == "admin").first()
        self.security_user = self.db.query(User).filter(User.role == "security").first()

    def _audit_events(self):
        return get_audit_events(db=self.db, current_user=self.admin_user)

    def tearDown(self):
        self.db.close()
        db_engine.dispose()

    def _register_agent(self, name="demo-agent", host="lab-host", role="log_collector", agent_secret=None):
        registration = register_agent(
            AgentRegisterRequest(
                name=name,
                host=host,
                role=role,
                token="slaid-demo-token",
                agent_secret=agent_secret,
            ),
            self.db,
        )
        self.assertTrue(registration.success)
        self.assertTrue(registration.agent_secret)
        return registration.agent_secret

    def test_register_ingest_and_read_alerts(self):
        health = get_health(self.db)
        self.assertEqual(health.status, "ok")
        self.assertTrue(health.database_ready)

        agent_secret = self._register_agent()

        response = ingest_logs(
            IngestLogsRequest(
                agent_name="demo-agent",
                host="lab-host",
                token=agent_secret,
                logs=[
                    IngestLogEvent(
                        log_type="auth",
                        source="journal:ssh.service",
                        content="Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                        content_hash="h1",
                    ),
                    IngestLogEvent(
                        log_type="web",
                        source="/var/log/apache2/access.log",
                        content='203.0.113.44 - - [30/Mar/2026] "GET /../../etc/passwd HTTP/1.1" 403 212',
                        content_hash="h2",
                    ),
                ],
            ),
            self.db,
        )

        self.assertEqual(response.accepted, 2)
        self.assertGreaterEqual(response.alerts_created, 1)
        self.assertEqual(len(get_agents(self.db, self.admin_user)), 1)
        self.assertEqual(export_agents(self.db, self.admin_user).count, 1)
        agent = get_agents(self.db, self.admin_user)[0]
        self.assertEqual(agent.status, "active")
        self.assertIsNotNone(agent.started_at)
        self.assertIsNotNone(agent.last_ingest)
        self.assertIn("Heartbeat", agent.state_reason)
        logs = get_logs(db=self.db, current_user=self.security_user)
        self.assertEqual(len(logs), 2)
        self.assertTrue(all(log.agent_name == "demo-agent" for log in logs))
        self.assertEqual(len(get_raw_logs(db=self.db, current_user=self.admin_user)), 2)
        self.assertGreaterEqual(len(get_alerts(db=self.db, current_user=self.security_user)), 1)

        stats = get_stats(self.db, self.security_user)
        self.assertEqual(stats.total_logs, 2)
        self.assertGreaterEqual(stats.total_attacks, 1)
        self.assertGreaterEqual(stats.open_alerts, 1)
        self.assertIn("auth", stats.logs_by_type)

        alerts = get_alerts(db=self.db, current_user=self.security_user)
        reviewed = review_alert(
            alerts[-1].id,
            AlertReviewRequest(
                review_status="acknowledged",
                feedback_label="confirmed_attack",
                reviewer_note="Reviewed from dashboard",
            ),
            self.db,
            self.security_user,
        )
        self.assertEqual(reviewed.review_status, "acknowledged")

        refreshed = get_alerts(db=self.db, current_user=self.security_user)
        self.assertEqual(refreshed[-1].review_status, "acknowledged")
        self.assertEqual(refreshed[-1].feedback_label, "confirmed_attack")
        reviewed_stats = get_stats(self.db, self.security_user)
        self.assertGreaterEqual(reviewed_stats.open_alerts, 1)
        exported = export_alerts(db=self.db, current_user=self.security_user)
        self.assertGreaterEqual(exported.count, 1)
        exported_logs = export_logs(db=self.db, current_user=self.security_user)
        self.assertEqual(exported_logs.count, 2)
        exported_raw_logs = export_raw_logs(db=self.db, current_user=self.admin_user)
        self.assertEqual(exported_raw_logs.count, 2)

    def test_agent_secret_authentication(self):
        registration = register_agent(
            AgentRegisterRequest(
                name="demo-agent",
                host="lab-host",
                role="log_collector",
                token="slaid-demo-token",
                agent_secret="agent-secret",
            ),
            self.db,
        )
        agent_secret = registration.agent_secret or "agent-secret"

        payload = IngestLogsRequest(
            agent_name="demo-agent",
            host="lab-host",
            token=agent_secret,
            logs=[
                IngestLogEvent(log_type="auth", source="journal:ssh.service", content="failed", content_hash="s1"),
            ],
        )

        response = ingest_logs(payload, self.db)
        self.assertEqual(response.accepted, 1)

        payload.token = "wrong-secret"
        with self.assertRaises(HTTPException) as ctx:
            ingest_logs(payload, self.db)
        self.assertEqual(ctx.exception.status_code, 401)

        audit_event = self._audit_events()[0]
        self.assertEqual(audit_event.action, "agent_auth")
        self.assertEqual(audit_event.outcome, "failed")
        self.assertEqual(audit_event.label, "suspicious")

    def test_login_sets_session_cookie_and_logout_revokes_it(self):
        response = Response()
        login = login_user(
            LoginRequest(identifier=self.admin_user.username, password=DEFAULT_ADMIN_PASSWORD),
            response,
            self.db,
        )
        self.assertEqual(login.role, "admin")
        self.assertEqual(login.username, self.admin_user.username)
        self.assertIn(SESSION_COOKIE_NAME, response.headers.get("set-cookie", ""))

        session_user = get_current_user(session_cookie=login.token, db=self.db)
        self.assertEqual(session_user.username, self.admin_user.username)

        logout_response = Response()
        logout_user(logout_response, session_user, self.db)
        self.assertIn(SESSION_COOKIE_NAME, logout_response.headers.get("set-cookie", ""))

        with self.assertRaises(HTTPException) as ctx:
            get_current_user(session_cookie=login.token, db=self.db)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_failed_login_is_written_to_audit_trail(self):
        with self.assertRaises(HTTPException) as ctx:
            login_user(
                LoginRequest(identifier=self.admin_user.username, password="wrong-password"),
                Response(),
                self.db,
            )
        self.assertEqual(ctx.exception.status_code, 401)

        login_events = [event for event in self._audit_events() if event.action == "login"]
        self.assertTrue(login_events)
        self.assertEqual(login_events[0].outcome, "failed")
        self.assertEqual(login_events[0].label, "suspicious")

    def test_login_lockout_escalates_after_consecutive_failures(self):
        request = LoginRequest(identifier=self.admin_user.username, password="wrong-password")

        for attempt in range(4):
            with self.assertRaises(HTTPException) as ctx:
                login_user(request, Response(), self.db)
            self.assertEqual(ctx.exception.status_code, 401, msg=f"attempt {attempt + 1} should still be a normal failure")

        with self.assertRaises(HTTPException) as ctx:
            login_user(request, Response(), self.db)
        self.assertEqual(ctx.exception.status_code, 423)
        self.assertIn("5 minute", ctx.exception.detail["message"])

        state = self.db.query(LoginLockout).filter(LoginLockout.identifier == f"user:{self.admin_user.id}").first()
        self.assertIsNotNone(state)
        self.assertEqual(state.lockout_level, 1)
        self.assertIsNotNone(state.lockout_until)

        state.lockout_until = utc_now() - timedelta(minutes=1)
        self.db.commit()

        for attempt in range(4):
            with self.assertRaises(HTTPException) as ctx:
                login_user(request, Response(), self.db)
            self.assertEqual(ctx.exception.status_code, 401, msg=f"post-expiry attempt {attempt + 1} should restart the streak")

        with self.assertRaises(HTTPException) as ctx:
            login_user(request, Response(), self.db)
        self.assertEqual(ctx.exception.status_code, 423)
        self.assertIn("10 minute", ctx.exception.detail["message"])

        state = self.db.query(LoginLockout).filter(LoginLockout.identifier == f"user:{self.admin_user.id}").first()
        self.assertIsNotNone(state)
        self.assertEqual(state.lockout_level, 2)
        self.assertIsNotNone(state.lockout_until)
        lockout_until = state.lockout_until if state.lockout_until.tzinfo else state.lockout_until.replace(tzinfo=utc_now().tzinfo)
        self.assertGreater(lockout_until, utc_now())

    def test_seeded_demo_users_resync_on_init(self):
        self.admin_user.password_salt = "00" * 16
        self.admin_user.password_hash = "00" * 32
        self.db.commit()

        init_db()
        self.db.expire_all()

        refreshed = self.db.query(User).filter(User.username == "admin").first()
        self.assertTrue(verify_password(DEFAULT_ADMIN_PASSWORD, refreshed.password_salt, refreshed.password_hash))

    def test_duplicate_raw_logs_are_ignored(self):
        agent_secret = self._register_agent()

        payload = IngestLogsRequest(
            agent_name="demo-agent",
            host="lab-host",
            token=agent_secret,
            logs=[
                IngestLogEvent(
                    log_type="auth",
                    source="journal:ssh.service",
                    content="Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                    content_hash="dup-1",
                ),
                IngestLogEvent(
                    log_type="auth",
                    source="journal:ssh.service",
                    content="Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                    content_hash="dup-1",
                ),
            ],
        )

        first = ingest_logs(payload, self.db)
        second = ingest_logs(payload, self.db)

        self.assertEqual(first.accepted, 1)
        self.assertEqual(second.accepted, 0)
        self.assertEqual(len(get_logs(db=self.db, current_user=self.security_user)), 1)
        self.assertEqual(len(get_raw_logs(db=self.db, current_user=self.admin_user)), 1)

    def test_stale_agents_are_not_counted_as_active(self):
        register_agent(
            AgentRegisterRequest(
                name="demo-agent",
                host="lab-host",
                role="log_collector",
                token="slaid-demo-token",
            ),
            self.db,
        )

        agent = self.db.query(AgentStatus).filter(AgentStatus.name == "demo-agent").first()
        agent.last_seen = utc_now() - timedelta(minutes=5)
        self.db.commit()

        agents = get_agents(self.db, self.admin_user)
        self.assertEqual(agents[0].status, "stale")

        stats = get_stats(self.db, self.security_user)
        self.assertEqual(stats.active_agents, 0)

    def test_internal_agents_stay_active_when_simulator_is_disabled(self):
        central_engine._register_agents()
        system_agents = self.db.query(AgentStatus).filter(
            AgentStatus.name.in_(["traffic_simulator", "ml_detection_agent", "rule_engine", "central_engine"])
        ).all()
        for agent in system_agents:
            agent.last_seen = utc_now() - timedelta(minutes=5)
        self.db.commit()

        central_engine._refresh_internal_agents()

        refreshed = get_agents(self.db, self.admin_user)
        system_statuses = {agent.name: agent.status for agent in refreshed if agent.name in {
            "traffic_simulator",
            "ml_detection_agent",
            "rule_engine",
            "central_engine",
        }}
        self.assertTrue(system_statuses)
        self.assertTrue(all(status == "active" for status in system_statuses.values()))
        stats = get_stats(self.db, self.security_user)
        self.assertEqual(stats.active_agents, 0)

    def test_agent_heartbeat_refreshes_status(self):
        agent_secret = self._register_agent()

        heartbeat = heartbeat_agent(
            "demo-agent",
            AgentHeartbeatRequest(
                token=agent_secret,
                host="lab-host",
                events_proc=17,
                last_error=None,
            ),
            self.db,
        )
        self.assertTrue(heartbeat.success)
        refreshed = get_agents(self.db, self.admin_user)
        self.assertEqual(refreshed[0].status, "active")
        self.assertEqual(refreshed[0].events_proc, 17)

    def test_agent_heartbeat_error_sets_error_state(self):
        agent_secret = self._register_agent()

        heartbeat_agent(
            "demo-agent",
            AgentHeartbeatRequest(
                token=agent_secret,
                host="lab-host",
                events_proc=17,
                last_error="network timeout",
            ),
            self.db,
        )

        refreshed = get_agents(self.db, self.admin_user)
        self.assertEqual(refreshed[0].status, "error")
        self.assertIn("network timeout", refreshed[0].state_reason)

    def test_unknown_agent_bootstraps_on_first_heartbeat(self):
        heartbeat = heartbeat_agent(
            "eyob",
            AgentHeartbeatRequest(
                token="bootstrap-secret",
                host="lab-host",
                events_proc=7,
                last_error=None,
            ),
            self.db,
        )
        self.assertTrue(heartbeat.success)

        agents = get_agents(self.db, self.admin_user)
        self.assertEqual(len(agents), 1)
        agent = agents[0]
        self.assertEqual(agent.name, "eyob")
        self.assertEqual(agent.host, "lab-host")
        self.assertEqual(agent.status, "active")
        self.assertEqual(agent.events_proc, 7)
        self.assertIsNotNone(agent.started_at)
        self.assertIsNotNone(agent.last_heartbeat)

    def test_command_queue_poll_and_result_submission(self):
        agent_secret = self._register_agent()

        block_response = block_ip(
            BlockIPRequest(ip="203.0.113.44", agent_name="demo-agent", duration_minutes=30, reason="Temporary containment"),
            self.db,
            self.admin_user,
        )
        self.assertIsNotNone(block_response.expires_at)
        blocked = get_blocked_ips(self.db, self.admin_user)
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0].agent_name, "demo-agent")
        self.assertEqual(blocked[0].block_type, "manual")
        self.assertEqual(blocked[0].source, "dashboard")
        self.assertIsNotNone(blocked[0].details)
        self.assertEqual(export_blocked_ips(self.db, self.admin_user).count, 1)

        created = create_command(
            CommandCreateRequest(
                agent_name="demo-agent",
                action="kill_process",
                target="evil-process",
                payload="pkill -f evil-process",
                created_by="dashboard",
                reason="Operator requested containment",
                source="dashboard",
            ),
            self.db,
            self.admin_user,
        )
        self.assertEqual(created.status, "pending")
        self.assertEqual(created.created_by, "admin")
        self.assertEqual(created.host, "lab-host")

        queued = get_commands(db=self.db, current_user=self.admin_user)
        self.assertEqual(len(queued), 2)
        exported = export_commands(db=self.db, current_user=self.admin_user)
        self.assertEqual(exported.count, 2)

        polled = poll_commands("demo-agent", agent_secret, self.db)
        self.assertEqual(len(polled), 2)
        self.assertTrue(all(item.status == "dispatched" for item in polled))
        agent = get_agents(self.db, self.admin_user)[0]
        self.assertIsNotNone(agent.last_command_poll)
        lock_token = next(item.lock_token for item in polled if item.id == created.id)

        result = submit_command_result(
            "demo-agent",
            CommandResultRequest(
                token=agent_secret,
                command_id=created.id,
                success=True,
                output="safe demo complete",
                lock_token=lock_token,
            ),
            self.db,
        )
        self.assertEqual(result.status, "completed")

    def test_expired_temporary_blocks_queue_unblock_commands_on_poll(self):
        agent_secret = self._register_agent()

        self.db.add(
            BlockedIP(
                ip="203.0.113.99",
                reason="Temporary containment",
                blocked_at=utc_now(),
                active=True,
                agent_name="demo-agent",
                host="lab-host",
                source="dashboard",
                block_type="manual",
                created_by="admin",
                expires_at=utc_now() - timedelta(seconds=1),
                details='{"reason":"Temporary containment"}',
            )
        )
        self.db.commit()

        queued = poll_commands("demo-agent", agent_secret, self.db)
        self.assertTrue(any(command.action == "unblock_ip" and command.target == "203.0.113.99" for command in queued))

        refreshed = self.db.query(BlockedIP).filter(BlockedIP.ip == "203.0.113.99").first()
        self.assertFalse(refreshed.active)
        self.assertEqual(refreshed.release_reason, "expired")

    def test_security_role_is_limited_to_containment_actions(self):
        agent_secret = self._register_agent()

        ingest_logs(
            IngestLogsRequest(
                agent_name="demo-agent",
                host="lab-host",
                token=agent_secret,
                logs=[
                    IngestLogEvent(
                        log_type="auth",
                        source="journal:ssh.service",
                        content="Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                        content_hash="role-test-1",
                    ),
                ],
            ),
            self.db,
        )

        logs = get_logs(db=self.db, current_user=self.security_user)
        self.assertEqual(len(logs), 1)

        alerts = get_alerts(db=self.db, current_user=self.security_user)
        reviewed = review_alert(
            alerts[-1].id,
            AlertReviewRequest(review_status="acknowledged", feedback_label="confirmed_attack"),
            self.db,
            self.security_user,
        )
        self.assertEqual(reviewed.review_status, "acknowledged")

        with self.assertRaises(HTTPException) as ctx:
            create_command(
                CommandCreateRequest(
                    agent_name="demo-agent",
                    action="kill_process",
                    target="evil-process",
                    source="dashboard",
                ),
                self.db,
                self.security_user,
            )
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx:
            block_ip(
                BlockIPRequest(ip="203.0.113.44", agent_name="demo-agent"),
                self.db,
                self.security_user,
            )
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx:
            clear_logs(self.db, self.security_user)
        self.assertEqual(ctx.exception.status_code, 403)

        with self.assertRaises(HTTPException) as ctx:
            get_raw_logs(db=self.db, current_user=self.security_user)
        self.assertEqual(ctx.exception.status_code, 403)

        denied_events = [event for event in self._audit_events() if event.outcome == "denied"]
        self.assertTrue(denied_events)
        self.assertTrue(any(event.action == "command_create" for event in denied_events))
        self.assertTrue(all(event.label == "suspicious" for event in denied_events))

    def test_admin_cannot_monitor_live_logs_or_alerts(self):
        agent_secret = self._register_agent()

        ingest_logs(
            IngestLogsRequest(
                agent_name="demo-agent",
                host="lab-host",
                token=agent_secret,
                logs=[
                    IngestLogEvent(
                        log_type="auth",
                        source="journal:ssh.service",
                        content="Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                        content_hash="admin-monitor-1",
                    ),
                ],
            ),
            self.db,
        )
        alert_id = get_alerts(db=self.db, current_user=self.security_user)[0].id

        for endpoint in (
            lambda: get_logs(db=self.db, current_user=self.admin_user),
            lambda: get_alerts(db=self.db, current_user=self.admin_user),
            lambda: get_stats(self.db, self.admin_user),
            lambda: export_logs(db=self.db, current_user=self.admin_user),
            lambda: export_alerts(db=self.db, current_user=self.admin_user),
            lambda: review_alert(
                alert_id,
                AlertReviewRequest(review_status="acknowledged", feedback_label="confirmed_attack"),
                self.db,
                self.admin_user,
            ),
        ):
            with self.assertRaises(HTTPException) as ctx:
                endpoint()
            self.assertEqual(ctx.exception.status_code, 403)

    def test_command_results_require_the_lock_token(self):
        agent_secret = self._register_agent()

        command = create_command(
            CommandCreateRequest(
                agent_name="demo-agent",
                action="block_ip",
                target="203.0.113.44",
                source="dashboard",
            ),
            self.db,
            self.admin_user,
        )
        dispatched = poll_commands("demo-agent", agent_secret, self.db)
        self.assertTrue(dispatched)

        with self.assertRaises(HTTPException) as ctx:
            submit_command_result(
                "demo-agent",
                CommandResultRequest(
                    token=agent_secret,
                    command_id=command.id,
                    success=True,
                    lock_token="wrong-lock",
                ),
                self.db,
            )
        self.assertEqual(ctx.exception.status_code, 403)

    def test_agent_revocation_requires_secret_rotation(self):
        registration = register_agent(
            AgentRegisterRequest(
                name="demo-agent",
                host="lab-host",
                role="log_collector",
                token="slaid-demo-token",
                agent_secret="agent-secret",
            ),
            self.db,
        )
        agent_secret = registration.agent_secret or "agent-secret"

        revoke_agent(
            "demo-agent",
            AgentRevokeRequest(reason="Host removed from service"),
            self.db,
            self.admin_user,
        )

        with self.assertRaises(HTTPException) as ctx:
            heartbeat_agent(
                "demo-agent",
                AgentHeartbeatRequest(token=agent_secret, host="lab-host", events_proc=1),
                self.db,
            )
        self.assertEqual(ctx.exception.status_code, 403)

        rotated = rotate_agent_secret(
            "demo-agent",
            AgentRevokeRequest(reason="Re-enrolled after cleanup"),
            self.db,
            self.admin_user,
        )
        self.assertTrue(rotated.agent_secret)

        heartbeat = heartbeat_agent(
            "demo-agent",
            AgentHeartbeatRequest(token=rotated.agent_secret, host="lab-host", events_proc=2),
            self.db,
        )
        self.assertTrue(heartbeat.success)


if __name__ == "__main__":
    unittest.main()
