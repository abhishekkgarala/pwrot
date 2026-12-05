from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.cli import build_parser  # noqa: E402


class TestReportDefaults(unittest.TestCase):
    def test_passwords_are_masked_by_default(self):
        args = build_parser().parse_args(["plan"])
        self.assertFalse(args.include_passwords)

    def test_plaintext_report_requires_explicit_flag(self):
        args = build_parser().parse_args(["plan", "--include-passwords"])
        self.assertTrue(args.include_passwords)

    def test_mask_and_include_passwords_conflict(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                build_parser().parse_args(["plan", "--mask", "--include-passwords"])


if __name__ == "__main__":
    unittest.main()
