import unittest
from unittest.mock import patch

import server


class ServerValidationTests(unittest.TestCase):
    def test_accepts_https_url(self):
        url, error = server.validate_url("https://example.com/login")
        self.assertIsNone(error)
        self.assertEqual(url, "https://example.com/login")

    def test_adds_https_scheme(self):
        url, error = server.validate_url("example.com/login")
        self.assertIsNone(error)
        self.assertEqual(url, "https://example.com/login")

    def test_rejects_invalid_scheme(self):
        _, error = server.validate_url("ftp://example.com/file")
        self.assertIn("HTTP and HTTPS", error)

    def test_rejects_whitespace(self):
        _, error = server.validate_url("https://example.com/bad path")
        self.assertIn("whitespace", error)

    def test_google_response_caches_clean_result(self):
        server.cache.clear()
        fake_response = type("FakeResponse", (), {
            "__enter__": lambda self: self,
            "__exit__": lambda self, *args: None,
            "read": lambda self: b'{"matches":[]}',
        })()
        with patch("server.urllib.request.urlopen", return_value=fake_response):
            first = server.google_safe_browsing_check("https://example.com", "test-key")
            second = server.google_safe_browsing_check("https://example.com", "test-key")

        self.assertEqual(first["status"], "clean")
        self.assertEqual(second["status"], "clean")


if __name__ == "__main__":
    unittest.main()
