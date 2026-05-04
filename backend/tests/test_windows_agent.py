import unittest

from agents.enterprise_client import CheckpointStore
from agents.windows_agent import WINDOWS_CHANNELS, build_powershell_query
from engine.log_parser import normalise_log


class WindowsAgentTests(unittest.TestCase):
    def test_build_powershell_query_includes_checkpoint_record(self):
        command = build_powershell_query("Security", 42, max_events=32)

        self.assertEqual(command[:3], ["powershell", "-NoProfile", "-NonInteractive"])
        self.assertIn("Security", command[-1])
        self.assertIn("RecordId -gt 42", command[-1])
        self.assertIn("MaxEvents 32", command[-1])

    def test_checkpoint_store_tracks_windows_sequences(self):
        store = CheckpointStore.__new__(CheckpointStore)
        store.path = None
        store.state = {"sources": {}}

        self.assertEqual(store.next_sequence("windows_security"), 1)
        self.assertEqual(store.next_sequence("windows_security"), 2)
        store.update_checkpoint("windows_security", "record:101")
        self.assertEqual(store.get_checkpoint("windows_security"), "record:101")

    def test_windows_log_parser_maps_sysmon_payload(self):
        parsed = normalise_log(
            {
                "log_type": "windows_sysmon",
                "content": '{"Message":"powershell.exe -EncodedCommand AAAA","RecordId":144}',
                "source": WINDOWS_CHANNELS["windows_sysmon"],
            },
            "win-lab-01",
        )

        self.assertEqual(parsed["event"], "Exploit Attempt")
        self.assertEqual(parsed["protocol"], "WINLOG")


if __name__ == "__main__":
    unittest.main()
