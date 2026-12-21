from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot import browser  # noqa: E402


class FakeContextManager:
    """Mimics sync_playwright(): a second start() while one runs fails."""

    running = 0
    starts = 0
    stops = 0

    def start(self):
        if FakeContextManager.running:
            raise RuntimeError(
                "It looks like you are using Playwright Sync API inside the asyncio loop."
            )
        FakeContextManager.running += 1
        FakeContextManager.starts += 1
        return FakePlaywright()


class FakePlaywright:
    def stop(self):
        FakeContextManager.running -= 1
        FakeContextManager.stops += 1


class TestSharedPlaywright(unittest.TestCase):
    def setUp(self):
        FakeContextManager.running = FakeContextManager.starts = FakeContextManager.stops = 0

    def test_nested_sessions_share_one_playwright(self):
        # The re-login check opens a second BrowserSession while the main one
        # is still open; starting a second sync Playwright there fails.
        with patch("playwright.sync_api.sync_playwright", FakeContextManager):
            outer = browser._acquire_playwright()
            inner = browser._acquire_playwright()
            self.assertIs(outer, inner)
            browser._release_playwright()
            self.assertEqual(FakeContextManager.stops, 0)
            browser._release_playwright()
        self.assertEqual(FakeContextManager.starts, 1)
        self.assertEqual(FakeContextManager.stops, 1)

    def test_playwright_restarts_after_full_release(self):
        with patch("playwright.sync_api.sync_playwright", FakeContextManager):
            browser._acquire_playwright()
            browser._release_playwright()
            browser._acquire_playwright()
            browser._release_playwright()
        self.assertEqual(FakeContextManager.starts, 2)
        self.assertEqual(FakeContextManager.stops, 2)


if __name__ == "__main__":
    unittest.main()
