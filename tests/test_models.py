from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.models import AccountResult, Status, domain_from_url  # noqa: E402


class TestDomain(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(domain_from_url("https://www.Example.com/login"), "example.com")
        self.assertEqual(domain_from_url("example.com"), "example.com")
        self.assertEqual(domain_from_url(""), "")
        self.assertEqual(domain_from_url("https://sub.example.com:8443/x"), "sub.example.com")


class TestResult(unittest.TestCase):
    def test_to_dict_masks_passwords(self):
        result = AccountResult(
            site="example.com",
            url="https://example.com",
            username="me",
            old_password="old",
            new_password="new",
            status=Status.UPDATED,
        )
        masked = result.to_dict()
        self.assertNotIn("old_password", masked)
        self.assertNotIn("new_password", masked)
        self.assertEqual(masked["status"], "updated")

        full = result.to_dict(include_passwords=True)
        self.assertEqual(full["new_password"], "new")


if __name__ == "__main__":
    unittest.main()
