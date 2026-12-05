from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.cli import build_parser, main  # noqa: E402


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


class TestZeroConfigCli(unittest.TestCase):
    def _run_plan(self, directory: Path, csv_path: Path, extra=None) -> int:
        old_cwd = Path.cwd()
        old_config = os.environ.pop("PWROT_CONFIG", None)
        try:
            os.chdir(directory)
            argv = list(extra or []) + ["plan", "--csv", str(csv_path)]
            with contextlib.redirect_stdout(io.StringIO()):
                return main(argv)
        finally:
            os.chdir(old_cwd)
            if old_config is not None:
                os.environ["PWROT_CONFIG"] = old_config

    def test_plan_works_without_config_when_csv_is_supplied(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            csv_path = base / "passwords.csv"
            csv_path.write_text(
                "url,username,password\n"
                "https://example.com/login,me@example.com,old\n",
                encoding="utf-8",
            )
            self.assertEqual(self._run_plan(base, csv_path), 0)
            self.assertTrue((base / "output" / "run.json").is_file())

    def test_explicit_missing_config_still_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            csv_path = base / "passwords.csv"
            csv_path.write_text(
                "url,username,password\n"
                "https://example.com/login,me@example.com,old\n",
                encoding="utf-8",
            )
            missing = base / "missing.yaml"
            self.assertEqual(
                self._run_plan(base, csv_path, ["-c", str(missing)]),
                1,
            )


if __name__ == "__main__":
    unittest.main()
