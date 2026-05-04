import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError

from agents import host_agent


class HostAgentTests(unittest.TestCase):
    def test_register_persists_bootstrap_secret(self):
        original_state = {
            "agent_secret_file": host_agent.AGENT_SECRET_FILE,
            "agent_secret": host_agent.AGENT_SECRET,
            "agent_name": host_agent.AGENT_NAME,
            "hostname": host_agent.HOSTNAME,
            "master_token": host_agent.MASTER_TOKEN,
            "post_json": host_agent.post_json,
        }

        with TemporaryDirectory() as tmpdir:
            secret_path = Path(tmpdir) / "agent.secret"

            def fake_post_json(path, payload):
                self.assertEqual(path, "/agents/register")
                self.assertNotIn("agent_secret", payload)
                self.assertEqual(payload["token"], "master-token")
                return {"success": True, "agent_secret": "issued-secret"}

            try:
                host_agent.AGENT_SECRET_FILE = secret_path
                host_agent.AGENT_SECRET = None
                host_agent.AGENT_NAME = "demo-agent"
                host_agent.HOSTNAME = "lab-host"
                host_agent.MASTER_TOKEN = "master-token"
                host_agent.post_json = fake_post_json

                secret = host_agent.register(force_new_secret=True)

                self.assertEqual(secret, "issued-secret")
                self.assertEqual(host_agent.AGENT_SECRET, "issued-secret")
                self.assertEqual(secret_path.read_text(encoding="utf-8").strip(), "issued-secret")
            finally:
                host_agent.AGENT_SECRET_FILE = original_state["agent_secret_file"]
                host_agent.AGENT_SECRET = original_state["agent_secret"]
                host_agent.AGENT_NAME = original_state["agent_name"]
                host_agent.HOSTNAME = original_state["hostname"]
                host_agent.MASTER_TOKEN = original_state["master_token"]
                host_agent.post_json = original_state["post_json"]

    def test_heartbeat_reregisters_when_backend_loses_agent(self):
        original_state = {
            "agent_secret_file": host_agent.AGENT_SECRET_FILE,
            "agent_secret": host_agent.AGENT_SECRET,
            "agent_name": host_agent.AGENT_NAME,
            "hostname": host_agent.HOSTNAME,
            "master_token": host_agent.MASTER_TOKEN,
            "post_json": host_agent.post_json,
        }

        calls = []

        with TemporaryDirectory() as tmpdir:
            secret_path = Path(tmpdir) / "agent.secret"

            def fake_post_json(path, payload):
                calls.append((path, payload.get("token")))
                if path == "/agents/register":
                    self.assertEqual(payload["token"], "master-token")
                    self.assertNotIn("agent_secret", payload)
                    return {"success": True, "agent_secret": "fresh-secret"}
                if path == "/agents/demo-agent/heartbeat":
                    if payload["token"] == "stale-secret":
                        raise HTTPError(path, 404, "Not Found", hdrs=None, fp=None)
                    self.assertEqual(payload["token"], "fresh-secret")
                    return {"success": True}
                self.fail(f"unexpected path {path}")

            try:
                host_agent.AGENT_SECRET_FILE = secret_path
                host_agent.AGENT_SECRET = "stale-secret"
                host_agent.AGENT_NAME = "demo-agent"
                host_agent.HOSTNAME = "lab-host"
                host_agent.MASTER_TOKEN = "master-token"
                host_agent.post_json = fake_post_json

                host_agent.heartbeat(events_proc=3)

                self.assertEqual(host_agent.AGENT_SECRET, "fresh-secret")
                self.assertEqual(
                    calls,
                    [
                        ("/agents/demo-agent/heartbeat", "stale-secret"),
                        ("/agents/register", "master-token"),
                        ("/agents/demo-agent/heartbeat", "fresh-secret"),
                    ],
                )
            finally:
                host_agent.AGENT_SECRET_FILE = original_state["agent_secret_file"]
                host_agent.AGENT_SECRET = original_state["agent_secret"]
                host_agent.AGENT_NAME = original_state["agent_name"]
                host_agent.HOSTNAME = original_state["hostname"]
                host_agent.MASTER_TOKEN = original_state["master_token"]
                host_agent.post_json = original_state["post_json"]


if __name__ == "__main__":
    unittest.main()
