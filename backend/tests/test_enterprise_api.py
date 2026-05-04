import unittest

from api.enterprise_routes import (
    enroll_agent_v1,
    get_collectors,
    get_enterprise_alerts,
    heartbeat_agent_v1,
    list_raw_archives,
    search_enterprise_events,
    submit_collector_batch,
)
from api.enterprise_schemas import (
    CollectorBatchRequest,
    CollectorEventIn,
    EnterpriseAgentEnrollRequest,
    EnterpriseAgentHeartbeatRequest,
    EnterpriseSourceHealth,
)
from database.db import SessionLocal, engine as db_engine, init_db
from database.models import (
    AgentStatus,
    BlockedIP,
    Campus,
    Collector,
    Command,
    HostAsset,
    HostGroup,
    LogEntry,
    LoginLockout,
    Organization,
    RawArchive,
    RawLog,
    Site,
    User,
)


def reset_db():
    init_db()
    session = SessionLocal()
    try:
        for model in (
            RawArchive,
            RawLog,
            LogEntry,
            Command,
            BlockedIP,
            AgentStatus,
            Collector,
            HostAsset,
            HostGroup,
            Site,
            Campus,
            Organization,
            LoginLockout,
        ):
            session.query(model).delete()
        session.commit()
    finally:
        session.close()


class EnterpriseApiTests(unittest.TestCase):
    def setUp(self):
        reset_db()
        self.db = SessionLocal()
        self.admin_user = self.db.query(User).filter(User.role == "admin").first()
        self.security_user = self.db.query(User).filter(User.role == "security").first()

    def tearDown(self):
        self.db.close()
        db_engine.dispose()

    def test_enterprise_enroll_batch_and_search_flow(self):
        enroll = enroll_agent_v1(
            EnterpriseAgentEnrollRequest(
                agent_id="linux-edge-01",
                host_id="edge-01",
                hostname="edge-01.slaid.local",
                os_type="linux",
                organization_id="bdu",
                campus_id="main",
                site_id="ict",
                host_group_id="servers",
                collector_id="main-collector",
                agent_version="2.0.0",
                enrollment_token="slaid-demo-token",
                capabilities=["detect_only", "linux_file_tail"],
                source_health=[EnterpriseSourceHealth(source_type="auth", status="healthy", checkpoint="offset:0")],
            ),
            self.db,
        )
        self.assertTrue(enroll.success)
        self.assertTrue(enroll.detect_only)

        heartbeat = heartbeat_agent_v1(
            "linux-edge-01",
            EnterpriseAgentHeartbeatRequest(
                token=enroll.agent_secret,
                collector_id="main-collector",
                events_proc=2,
                source_health=[EnterpriseSourceHealth(source_type="auth", status="healthy", checkpoint="offset:42")],
                last_checkpoint={"auth": {"sequence": 2, "checkpoint": "offset:42"}},
            ),
            self.db,
        )
        self.assertTrue(heartbeat.success)

        batch = submit_collector_batch(
            "main-collector",
            CollectorBatchRequest(
                collector_token="slaid-demo-token",
                organization_id="bdu",
                campus_id="main",
                site_id="ict",
                events=[
                    CollectorEventIn(
                        agent_id="linux-edge-01",
                        host_id="edge-01",
                        os_type="linux",
                        campus_id="main",
                        site_id="ict",
                        collector_id="main-collector",
                        agent_version="2.0.0",
                        source_type="auth",
                        sequence=1,
                        checkpoint="offset:84",
                        event_time="2026-04-22T12:00:00Z",
                        raw_payload="Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                        payload_sha256="sha-auth-1",
                        source_path="/var/log/auth.log",
                    ),
                    CollectorEventIn(
                        agent_id="linux-edge-01",
                        host_id="edge-01",
                        os_type="linux",
                        campus_id="main",
                        site_id="ict",
                        collector_id="main-collector",
                        agent_version="2.0.0",
                        source_type="windows_sysmon",
                        sequence=2,
                        checkpoint="record:144",
                        event_time="2026-04-22T12:01:00Z",
                        raw_payload='{"Message":"powershell.exe -EncodedCommand AAAA","RecordId":144}',
                        payload_sha256="sha-win-1",
                        source_path="Microsoft-Windows-Sysmon/Operational",
                    ),
                ],
            ),
            self.db,
        )
        self.assertEqual(batch.accepted, 2)
        self.assertGreaterEqual(batch.alerts_created, 1)

        alerts = get_enterprise_alerts(db=self.db, current_user=self.security_user)
        self.assertGreaterEqual(alerts.count, 1)
        self.assertEqual(alerts.alerts[0].campus_id, "main")

        search = search_enterprise_events(q="powershell", db=self.db, current_user=self.security_user)
        self.assertEqual(search.count, 1)
        self.assertEqual(search.results[0].log_type, "windows_sysmon")

        archives = list_raw_archives(db=self.db, current_user=self.admin_user)
        self.assertEqual(archives.count, 1)
        self.assertEqual(archives.archives[0].record_count, 2)
        self.assertGreater(archives.archives[0].payload_bytes, 0)

        collectors = get_collectors(db=self.db, current_user=self.security_user)
        self.assertEqual(len(collectors), 1)
        self.assertTrue(collectors[0].detect_only)

    def test_replayed_batch_is_deduplicated_by_sequence(self):
        enroll = enroll_agent_v1(
            EnterpriseAgentEnrollRequest(
                agent_id="linux-edge-02",
                host_id="edge-02",
                hostname="edge-02.slaid.local",
                os_type="linux",
                organization_id="bdu",
                campus_id="south",
                site_id="lab",
                host_group_id="servers",
                collector_id="south-collector",
                agent_version="2.0.0",
                enrollment_token="slaid-demo-token",
            ),
            self.db,
        )

        payload = CollectorBatchRequest(
            collector_token="slaid-demo-token",
            organization_id="bdu",
            campus_id="south",
            site_id="lab",
            replay=False,
            events=[
                CollectorEventIn(
                    agent_id="linux-edge-02",
                    host_id="edge-02",
                    os_type="linux",
                    campus_id="south",
                    site_id="lab",
                    collector_id="south-collector",
                    agent_version="2.0.0",
                    source_type="auth",
                    sequence=7,
                    checkpoint="offset:200",
                    event_time="2026-04-22T12:00:00Z",
                    raw_payload="Failed password for invalid user root from 198.51.100.18 port 22 ssh2",
                    payload_sha256="sha-auth-7",
                    source_path="/var/log/auth.log",
                ),
            ],
        )

        first = submit_collector_batch("south-collector", payload, self.db)
        self.assertEqual(first.accepted, 1)

        replay_payload = payload.model_copy(update={"replay": True})
        second = submit_collector_batch("south-collector", replay_payload, self.db)
        self.assertEqual(second.accepted, 0)

        archives = list_raw_archives(db=self.db, current_user=self.admin_user)
        self.assertEqual(archives.count, 2)

        search = search_enterprise_events(db=self.db, current_user=self.security_user)
        self.assertEqual(search.count, 1)


if __name__ == "__main__":
    unittest.main()
