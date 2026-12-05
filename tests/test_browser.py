from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.browser import detect_browser_executables  # noqa: E402


class TestBrowserDetection(unittest.TestCase):
    def test_windows_finds_chrome_edge_brave_chromium(self):
        with (
            patch("pwrot.browser.sys.platform", "win32"),
            patch.dict(
                os.environ,
                {
                    "PROGRAMFILES": "C:/Program Files",
                    "PROGRAMFILES(X86)": "C:/Program Files (x86)",
                    "LOCALAPPDATA": "C:/Users/test/AppData/Local",
                },
                clear=True,
            ),
            patch.object(Path, "is_file", return_value=True),
        ):
            names = [path.name for path in detect_browser_executables()]
        self.assertIn("chrome.exe", names)
        self.assertIn("msedge.exe", names)
        self.assertIn("brave.exe", names)

    def test_macos_checks_application_bundle_paths(self):
        with (
            patch("pwrot.browser.sys.platform", "darwin"),
            patch.object(Path, "is_file", return_value=True),
        ):
            paths = [str(path) for path in detect_browser_executables()]
        self.assertTrue(any(path.endswith("Google Chrome") for path in paths))
        self.assertTrue(any(path.endswith("Microsoft Edge") for path in paths))
        self.assertTrue(any(path.endswith("Brave Browser") for path in paths))

    def test_linux_uses_which(self):
        def fake_which(name):
            if name in {"google-chrome", "brave-browser", "chromium"}:
                return f"/usr/bin/{name}"
            return None

        with (
            patch("pwrot.browser.sys.platform", "linux"),
            patch("pwrot.browser.shutil.which", side_effect=fake_which),
            patch.object(Path, "is_file", return_value=True),
        ):
            names = [path.name for path in detect_browser_executables()]
        self.assertIn("google-chrome", names)
        self.assertIn("brave-browser", names)
        self.assertIn("chromium", names)


if __name__ == "__main__":
    unittest.main()
