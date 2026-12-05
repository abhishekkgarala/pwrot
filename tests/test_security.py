from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.security import (  # noqa: E402
    generate_password,
    hash_secret,
    mask,
    redact,
    restrict_file,
)


class TestSecurity(unittest.TestCase):
    def test_password_shape(self):
        password = generate_password(24, symbols=True)
        self.assertEqual(len(password), 24)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(c in "!@#$%^&*()-_=+[]{}:,.?" for c in password))

    def test_passwords_are_unique(self):
        self.assertNotEqual(generate_password(20), generate_password(20))

    def test_mask(self):
        self.assertEqual(mask(""), "")
        self.assertNotIn("secret", mask("secretvalue"))
        self.assertEqual(mask("abc"), "***")

    def test_hash_is_stable(self):
        self.assertEqual(hash_secret("x"), hash_secret("x"))
        self.assertNotEqual(hash_secret("x"), hash_secret("y"))

    def test_redact(self):
        self.assertEqual(redact("pw=secret123", ["secret123"]), "pw=***")

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_restrict_file_sets_owner_only_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "secret.txt"
            path.write_text("secret", encoding="utf-8")
            os.chmod(path, 0o644)
            restrict_file(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
