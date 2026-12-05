from __future__ import annotations

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.mail import Mailbox, extract_code  # noqa: E402


def message(text: str, sender: str = "Security <no-reply@example.com>", subject: str = ""):
    return SimpleNamespace(text=text, sender=sender, subject=subject)


class FakeClient:
    def __init__(self, messages):
        self.messages = messages
        self.closed = False

    def fetch(self, since=None, limit=10):
        return self.messages[:limit]

    def close(self):
        self.closed = True


class TestExtractCode(unittest.TestCase):
    def test_labelled_code(self):
        self.assertEqual(extract_code("Your verification code is 482913."), "482913")

    def test_pin(self):
        self.assertEqual(extract_code("Your PIN: 4321"), "4321")

    def test_six_digit_code(self):
        self.assertEqual(extract_code("Use 123456 to continue"), "123456")

    def test_year_is_ignored(self):
        self.assertIsNone(extract_code("Copyright 2026 example.com"))

    def test_no_code(self):
        self.assertIsNone(extract_code("Welcome to the site"))


class TestMailbox(unittest.TestCase):
    def setUp(self):
        self.started = datetime.now(timezone.utc)

    def test_domain_matching(self):
        self.assertTrue(Mailbox._matches(message("hello"), "example.com"))
        self.assertFalse(Mailbox._matches(message("hello"), "other.com"))
        sub = message("x", sender="noreply@auth.example.com")
        self.assertTrue(Mailbox._matches(sub, "example.com"))

    def test_pick_link_prefers_reset_on_domain(self):
        text = (
            "Unsubscribe https://example.com/unsubscribe "
            "Reset https://example.com/reset?token=abc"
        )
        self.assertEqual(
            Mailbox._pick_link(text, "example.com"),
            "https://example.com/reset?token=abc",
        )

    def test_pick_link_skips_unsubscribe(self):
        text = "https://example.com/unsubscribe https://example.com/help"
        self.assertIsNone(Mailbox._pick_link(text, "example.com"))

    def test_pick_link_rejects_offsite_reset(self):
        text = "Reset https://evil.example.net/reset?token=abc"
        self.assertIsNone(Mailbox._pick_link(text, "example.com"))

    def test_wait_for_otp(self):
        mailbox = Mailbox(FakeClient([message("Your code is 654321")]), poll_seconds=0.5)
        self.assertEqual(mailbox.wait_for_otp("example.com", self.started, timeout=2), "654321")

    def test_wait_for_otp_timeout(self):
        mailbox = Mailbox(FakeClient([message("no code here")]), poll_seconds=0.5)
        self.assertIsNone(mailbox.wait_for_otp("example.com", self.started, timeout=1))

    def test_wait_for_link(self):
        mailbox = Mailbox(
            FakeClient([message("Reset: https://example.com/reset?token=xyz")]),
            poll_seconds=0.5,
        )
        self.assertEqual(
            mailbox.wait_for_link("example.com", self.started, timeout=2),
            "https://example.com/reset?token=xyz",
        )

    def test_wait_for_confirmation(self):
        mailbox = Mailbox(
            FakeClient([message("Your password has been changed.", subject="Security")]),
            poll_seconds=0.5,
        )
        self.assertTrue(mailbox.wait_for_confirmation("example.com", self.started, timeout=2))

    def test_close(self):
        client = FakeClient([])
        Mailbox(client).close()
        self.assertTrue(client.closed)


if __name__ == "__main__":
    unittest.main()
