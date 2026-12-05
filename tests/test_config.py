from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.config import Config, load_env_file  # noqa: E402


class TestConfig(unittest.TestCase):
    def test_resolve_is_relative_to_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.yaml"
            config_path.write_text("report:\n  path: out/run.json\n", encoding="utf-8")
            config = Config.load(config_path)
            self.assertEqual(
                config.resolve(config.get("report.path")),
                (Path(tmp) / "out" / "run.json").resolve(),
            )

    def test_dotted_get_and_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.yaml"
            config_path.write_text("llm:\n  model: qwen3.5:4b\n", encoding="utf-8")
            config = Config.load(config_path)
            self.assertEqual(config.get("llm.model"), "qwen3.5:4b")
            self.assertEqual(config.get("missing.key", "fallback"), "fallback")
            self.assertEqual(config.section("llm")["model"], "qwen3.5:4b")
            self.assertEqual(config.section("missing"), {})

    def test_env_file_does_not_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "PWROT_TEST_A=from-file\nPWROT_TEST_B='two words'\n", encoding="utf-8"
            )
            os.environ.pop("PWROT_TEST_A", None)
            os.environ.pop("PWROT_TEST_B", None)
            load_env_file(env_path)
            try:
                self.assertEqual(os.environ["PWROT_TEST_A"], "from-file")
                self.assertEqual(os.environ["PWROT_TEST_B"], "two words")
                load_env_file(env_path)
                self.assertEqual(os.environ["PWROT_TEST_A"], "from-file")
            finally:
                os.environ.pop("PWROT_TEST_A", None)
                os.environ.pop("PWROT_TEST_B", None)

    def test_builtin_defaults_are_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            config = Config.defaults(base / "config.yaml")
            self.assertEqual(config.base_dir, base.resolve())
            self.assertTrue(config.get("verification.relogin"))
            self.assertFalse(config.get("passwords.sync"))
            self.assertFalse(config.get("browser.headless"))
            self.assertIn("*bank*", config.get("safety.skip_domains"))
            self.assertEqual(config.get("verification.timeout_seconds"), 90)
            self.assertIsNone(config.get("browser.channel"))


if __name__ == "__main__":
    unittest.main()
