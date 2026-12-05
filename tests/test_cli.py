from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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


class TestGuidedCli(unittest.TestCase):
    def test_no_arguments_uses_wizard_and_all_accounts(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            csv_path = base / "Passwords.csv"
            csv_path.write_text(
                "url,username,password\n"
                "https://example.com/login,me@example.com,old\n",
                encoding="utf-8",
            )
            captured = {}

            def fake_run(args, config):
                captured["args"] = args
                captured["config"] = config
                return 0

            old_cwd = Path.cwd()
            try:
                os.chdir(base)
                with (
                    patch("pwrot.cli._discover_csvs", return_value=[(csv_path, 1)]),
                    patch("pwrot.cli._run", fake_run),
                    patch("builtins.input", return_value="ROTATE"),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(main([]), 0)
            finally:
                os.chdir(old_cwd)

            args = captured["args"]
            self.assertTrue(args.live)
            self.assertIsNone(args.limit)
            self.assertEqual(args.site, [])
            self.assertEqual(Path(args.csv).resolve(), csv_path.resolve())
            self.assertTrue(captured["config"].get("verification.relogin"))

    def test_wizard_cancel_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            csv_path = base / "Passwords.csv"
            csv_path.write_text(
                "url,username,password\n"
                "https://example.com/login,me@example.com,old\n",
                encoding="utf-8",
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(base)
                with (
                    patch("pwrot.cli._discover_csvs", return_value=[(csv_path, 1)]),
                    patch(
                        "pwrot.cli._run",
                        side_effect=AssertionError("must not run"),
                    ),
                    patch("builtins.input", return_value=""),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(main([]), 0)
            finally:
                os.chdir(old_cwd)

    def test_parser_allows_no_subcommand(self):
        self.assertIsNone(build_parser().parse_args([]).command)


if __name__ == "__main__":
    unittest.main()
