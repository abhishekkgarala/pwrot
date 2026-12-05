from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.totp import generate_totp  # noqa: E402


class TestTotp(unittest.TestCase):
    def test_rfc_vector(self):
        # RFC 6238 test vector, SHA-1, 8 digits, T=59.
        self.assertEqual(
            generate_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", at=59, digits=8),
            "94287082",
        )

    def test_otpauth_uri(self):
        uri = "otpauth://totp/Example:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30"
        self.assertEqual(generate_totp(uri, at=59), "94287082")

    def test_invalid_seed(self):
        with self.assertRaises(ValueError):
            generate_totp("not base32 !!")


if __name__ == "__main__":
    unittest.main()
