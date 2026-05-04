import unittest
from unittest.mock import patch

from agents import host_agent


class HostAgentSourceSelectionTests(unittest.TestCase):
    @patch("agents.host_agent.os.access", return_value=False)
    @patch("agents.host_agent.Path.exists", return_value=False)
    @patch("agents.host_agent.Path.is_file", return_value=False)
    def test_build_tailer_falls_back_to_journal_when_file_is_unavailable(self, *_):
        tailer = host_agent.build_tailer("auth", "/var/log/auth.log")
        self.assertIsInstance(tailer, host_agent.JournalTailer)

    @patch("agents.host_agent.os.access", return_value=True)
    @patch("agents.host_agent.Path.exists", return_value=True)
    @patch("agents.host_agent.Path.is_file", return_value=True)
    def test_build_tailer_uses_file_when_readable(self, *_):
        tailer = host_agent.build_tailer("syslog", "/var/log/syslog")
        self.assertIsInstance(tailer, host_agent.LogTailer)

    def test_parse_source_mapping_supports_extra_sources(self):
        parsed = host_agent._parse_source_mapping(
            "kernel=/var/log/kern.log;postgres=/var/log/postgresql/postgresql.log"
        )

        self.assertEqual(
            parsed,
            {
                "kernel": "/var/log/kern.log",
                "postgres": "/var/log/postgresql/postgresql.log",
            },
        )

    def test_journal_bootstrap_overlap_is_merged_without_duplicates(self):
        merged = host_agent.JournalTailer._merge_bootstrap_lines(
            ["line-1", "line-2", "line-3"],
            ["line-3", "line-4"],
        )

        self.assertEqual(merged, ["line-1", "line-2", "line-3", "line-4"])

    def test_journal_tailer_bootstraps_once_then_switches_to_stream(self):
        tailer = host_agent.JournalTailer("ssh.service")

        with (
            patch.object(tailer, "_bootstrap_stream", return_value=["boot-line"]) as bootstrap_stream,
            patch.object(tailer, "_read_stream", return_value=["live-line"]) as read_stream,
        ):
            self.assertEqual(tailer.read_new_lines(), ["boot-line"])
            self.assertEqual(tailer.read_new_lines(), ["live-line"])

        bootstrap_stream.assert_called_once_with("ssh.service")
        read_stream.assert_called_once_with("ssh.service")


if __name__ == "__main__":
    unittest.main()
