import re
import unittest

from config import (
    PRIVATE_NETWORK_ORIGIN_REGEX,
    _build_cors_allowed_origins,
)


class CorsConfigTests(unittest.TestCase):
    def test_build_cors_allowed_origins_normalises_and_deduplicates(self):
        origins = _build_cors_allowed_origins(
            "http://192.168.1.20:5173/dashboard",
            "https://dashboard.example.com/app, http://localhost:5173",
        )

        self.assertIn("http://192.168.1.20:5173", origins)
        self.assertIn("https://dashboard.example.com", origins)
        self.assertEqual(origins.count("http://localhost:5173"), 1)

    def test_private_network_origin_regex_matches_common_dev_hosts(self):
        self.assertTrue(re.match(PRIVATE_NETWORK_ORIGIN_REGEX, "http://192.168.1.20:5173"))
        self.assertTrue(re.match(PRIVATE_NETWORK_ORIGIN_REGEX, "http://10.0.0.8:3000"))
        self.assertTrue(re.match(PRIVATE_NETWORK_ORIGIN_REGEX, "http://127.0.0.1:5173"))
        self.assertIsNone(re.match(PRIVATE_NETWORK_ORIGIN_REGEX, "https://dashboard.example.com"))


if __name__ == "__main__":
    unittest.main()
