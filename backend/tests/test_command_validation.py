import unittest

from fastapi import HTTPException

from api.routes import _validate_command


class CommandValidationTests(unittest.TestCase):
    def test_allows_supported_command_targets(self):
        _validate_command("block_ip", "203.0.113.44")
        _validate_command("kill_process", "evil-process")

    def test_rejects_invalid_ip_target(self):
        with self.assertRaises(HTTPException) as ctx:
            _validate_command("block_ip", "bad-ip")
        self.assertIn("IPv4", ctx.exception.detail)

    def test_rejects_unsupported_action(self):
        with self.assertRaises(HTTPException) as ctx:
            _validate_command("reboot_host", "anything")
        self.assertIn("Unsupported action", ctx.exception.detail)


if __name__ == "__main__":
    unittest.main()
