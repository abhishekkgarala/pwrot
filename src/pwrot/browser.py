from __future__ import annotations

import os
import re
import shutil
import sys
import time
from pathlib import Path

from .security import restrict_dir, restrict_file


def detect_browser_executables() -> list[Path]:
    """Return installed Chromium-family browser executables, most common first."""
    found: list[Path] = []

    def add(candidate: str | Path | None) -> None:
        if not candidate:
            return
        path = Path(candidate)
        if path.is_file() and path not in found:
            found.append(path)

    if sys.platform.startswith("win"):
        roots = [
            os.environ.get("PROGRAMFILES"),
            os.environ.get("PROGRAMFILES(X86)"),
            os.environ.get("LOCALAPPDATA"),
        ]
        relatives = [
            ("Google/Chrome/Application/chrome.exe", "Chrome"),
            ("Microsoft/Edge/Application/msedge.exe", "Edge"),
            ("BraveSoftware/Brave-Browser/Application/brave.exe", "Brave"),
            ("Chromium/Application/chrome.exe", "Chromium"),
        ]
        for root in roots:
            if not root:
                continue
            for relative, _label in relatives:
                add(Path(root) / relative)
    elif sys.platform == "darwin":
        for relative in (
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "Brave Browser.app/Contents/MacOS/Brave Browser",
            "Chromium.app/Contents/MacOS/Chromium",
        ):
            add(Path("/Applications") / relative)
    else:
        for name in (
            "google-chrome",
            "google-chrome-stable",
            "microsoft-edge",
            "microsoft-edge-stable",
            "brave-browser",
            "brave",
            "chromium",
            "chromium-browser",
        ):
            add(shutil.which(name))
    return found


# One sync Playwright per process: the re-login check opens a second
# BrowserSession while the main one is still open, and a nested
# sync_playwright().start() fails ("Sync API inside the asyncio loop").
_shared_playwright = None
_shared_refs = 0


def _acquire_playwright():
    global _shared_playwright, _shared_refs
    if _shared_playwright is None:
        from playwright.sync_api import sync_playwright

        _shared_playwright = sync_playwright().start()
    _shared_refs += 1
    return _shared_playwright


def _release_playwright() -> None:
    global _shared_playwright, _shared_refs
    _shared_refs = max(0, _shared_refs - 1)
    if _shared_refs == 0 and _shared_playwright is not None:
        playwright, _shared_playwright = _shared_playwright, None
        try:
            playwright.stop()
        except Exception:
            pass


class BrowserError(RuntimeError):
    """Raised when the browser cannot be started or attached."""


class BrowserSession:
    """Playwright wrapper.

    Two modes:
      * launch_persistent_context -> a dedicated profile under `.browser-profile`
      * connect_over_cdp -> attach to a Chrome you already started (keeps logins
        and the password-manager extension available)
    """

    def __init__(
        self,
        headless: bool = False,
        slow_mo_ms: int = 0,
        timeout_ms: int = 30000,
        profile_dir: Path | None = None,
        channel: str | None = "chrome",
        attach_url: str | None = None,
        screenshot_dir: Path | None = None,
        executable_path: Path | None = None,
    ):
        self.headless = headless
        self.slow_mo_ms = slow_mo_ms
        self.timeout_ms = timeout_ms
        self.profile_dir = Path(profile_dir) if profile_dir else Path(".browser-profile")
        self.channel = channel or None
        self.attach_url = attach_url
        self.executable_path = executable_path
        self.screenshot_dir = screenshot_dir
        self._pw = None
        self.context = None
        self.browser = None
        self._pages = []
        self._owns_context = False
        self.dialogs: list[str] = []

    def __enter__(self) -> BrowserSession:
        try:
            import playwright.sync_api  # noqa: F401
        except ImportError as exc:  # pragma: no cover - dependency error
            raise BrowserError("Playwright is not installed: pip install playwright") from exc

        self._pw = _acquire_playwright()
        if self.attach_url:
            try:
                self.browser = self._pw.chromium.connect_over_cdp(self.attach_url)
            except Exception as exc:
                self._stop()
                raise BrowserError(
                    f"Cannot attach to Chrome at {self.attach_url}. Start Chrome with "
                    "--remote-debugging-port=9222 first."
                ) from exc
            contexts = self.browser.contexts
            self.context = contexts[0] if contexts else self.browser.new_context()
        else:
            self.profile_dir.mkdir(parents=True, exist_ok=True)
            restrict_dir(self.profile_dir)
            # Prefer an explicit browser executable, then the requested
            # channel, then any installed Chrome/Edge/Brave/Chromium, then the
            # bundled full Chromium, then Playwright's default install.
            candidates: list[tuple[str | None, Path | None]] = []
            if self.executable_path is not None:
                candidates.append((None, self.executable_path))
            if self.channel:
                candidates.append((self.channel, None))
            candidates.extend((None, path) for path in detect_browser_executables())
            candidates.extend([("chrome", None), ("msedge", None)])
            candidates.extend([("chromium", None), (None, None)])
            last_error: Exception | None = None
            seen: set[tuple[str | None, str | None]] = set()
            for channel, executable in candidates:
                key = (channel, str(executable) if executable else None)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    self.context = self._launch(channel, executable)
                    break
                except Exception as exc:
                    last_error = exc
            if self.context is None:
                self._stop()
                raise BrowserError(
                    f"Could not start a browser ({last_error}). Run `playwright install chromium`."
                ) from last_error
            self._owns_context = True
        self.context.set_default_timeout(self.timeout_ms)
        return self

    def _launch(self, channel: str | None, executable: Path | None = None):
        kwargs = {
            "user_data_dir": str(self.profile_dir),
            "headless": self.headless,
            "slow_mo": self.slow_mo_ms or 0,
            "viewport": {"width": 1440, "height": 900},
            "args": ["--disable-blink-features=AutomationControlled"],
        }
        if executable is not None:
            kwargs["executable_path"] = str(executable)
        elif channel:
            kwargs["channel"] = channel
        return self._pw.chromium.launch_persistent_context(**kwargs)

    def new_page(self):
        if self.context is None:
            raise BrowserError("Browser session is not started")
        page = self.context.new_page()
        page.set_default_timeout(self.timeout_ms)
        page.on("dialog", self._on_dialog)
        self._pages.append(page)
        return page

    def _on_dialog(self, dialog) -> None:
        self.dialogs.append(f"{dialog.type}: {dialog.message}")
        try:
            dialog.accept()
        except Exception:
            pass

    def screenshot(self, page, label: str) -> Path | None:
        if self.screenshot_dir is None:
            return None
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", label)[:80] or "page"
        path = self.screenshot_dir / f"{safe}-{int(time.time())}.png"
        try:
            page.screenshot(path=str(path), full_page=True)
            restrict_file(path)
            return path
        except Exception:
            return None

    def close(self) -> None:
        for page in self._pages:
            try:
                page.close()
            except Exception:
                pass
        self._pages.clear()
        if self._owns_context and self.context is not None:
            try:
                self.context.close()
            except Exception:
                pass
        self._stop()

    def _stop(self) -> None:
        if self._pw is not None:
            self._pw = None
            _release_playwright()

    def __exit__(self, *_exc) -> None:
        self.close()
