from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.gmail_imap import GmailClient, GmailError, extract_link, extract_links  # noqa: E402


class TestGmailClient(unittest.TestCase):
    def test_app_password_spaces_are_removed(self):
        client = GmailClient("me@example.com", "abcd efgh ijkl mnop")
        self.assertEqual(client.app_password, "abcdefghijklmnop")

    def test_missing_credentials_are_rejected(self):
        with self.assertRaises(GmailError):
            GmailClient("", "secret")

    def test_extract_link_prefers_the_site_domain(self):
        text = (
            "Unsubscribe https://other.com/unsubscribe "
            "Reset https://accounts.example.com/reset?token=abc"
        )
        self.assertEqual(
            extract_link([text], "example.com"),
            "https://accounts.example.com/reset?token=abc",
        )

    def test_extract_links_are_unique(self):
        text = "https://example.com/a https://example.com/a https://example.com/b"
        self.assertEqual(
            extract_links([text]),
            ["https://example.com/a", "https://example.com/b"],
        )


if __name__ == "__main__":
    unittest.main()
