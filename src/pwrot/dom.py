from __future__ import annotations

import re
import time
from pathlib import Path

from .security import restrict_file


class DomError(RuntimeError):
    """Raised when a browser page cannot be inspected or driven."""


_SNAPSHOT_JS = r"""
() => {
  document.querySelectorAll('[data-pwrot-id]').forEach((el) => el.removeAttribute('data-pwrot-id'));
  const visible = (el) => {
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 1 && rect.height > 1;
  };
  const nodes = [...document.querySelectorAll(
    'input, button, select, textarea, a, [role="button"], [contenteditable="true"]'
  )].filter(visible).slice(0, 250);
  const elements = nodes.map((el, index) => {
    el.setAttribute('data-pwrot-id', String(index));
    let text = (el.innerText || '').trim();
    // Never read input/textarea/select values. They can contain passwords,
    // OTPs or recovery answers even when their type is not "password".
    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') {
      text = '';
    }
    return {
      id: index,
      tag: el.tagName.toLowerCase(),
      type: (el.getAttribute('type') || '').toLowerCase(),
      name: el.getAttribute('name') || '',
      input_id: el.id || '',
      autocomplete: (el.getAttribute('autocomplete') || '').toLowerCase(),
      placeholder: el.getAttribute('placeholder') || '',
      aria: el.getAttribute('aria-label') || '',
      title: el.getAttribute('title') || '',
      text: text.slice(0, 120),
      href: el.getAttribute('href') || '',
      maxlength: Number(el.getAttribute('maxlength') || 0),
      disabled: Boolean(el.disabled),
    };
  });
  return {
    url: location.href,
    title: document.title,
    text: (document.body ? document.body.innerText : '').slice(0, 8000),
    elements,
    iframes: [...document.querySelectorAll('iframe')].slice(0, 12).map((frame) => {
      const rect = frame.getBoundingClientRect();
      return {
        src: frame.src || '',
        title: frame.title || '',
        width: Math.round(rect.width),
        height: Math.round(rect.height),
      };
    }),
  };
}
"""


_RECORDER_JS = r"""
() => {
  if (window.__pwrotRecorder) {
    window.__pwrotRecorder.actions.length = 0;
    return;
  }
  const actions = [];
  const describe = (el) => {
    if (!el || !el.tagName) return null;
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute('type') || '').toLowerCase();
    let selector = tag;
    if (el.id) {
      selector += '#' + el.id;
    } else if (el.getAttribute('name')) {
      selector += '[name="' + el.getAttribute('name') + '"]';
    }
    // Never read el.value: it can contain a password or a one-time code.
    return {
      tag,
      type,
      id: el.id || '',
      name: el.getAttribute('name') || '',
      text: (el.innerText || '').trim().slice(0, 120),
      aria: el.getAttribute('aria-label') || '',
      placeholder: el.getAttribute('placeholder') || '',
      selector,
    };
  };
  const push = (action, el) => {
    const detail = describe(el);
    if (!detail) return;
    actions.push({ action, ...detail, url: location.href, at: Date.now() });
    if (actions.length > 200) actions.shift();
  };
  document.addEventListener('click', (event) => push('click', event.target), true);
  document.addEventListener('change', (event) => push('change', event.target), true);
  document.addEventListener('submit', (event) => push('submit', event.target), true);
  const wrapHistory = (name) => {
    const original = history[name];
    history[name] = function (...args) {
      const result = original.apply(this, args);
      actions.push({ action: 'navigate', url: location.href, at: Date.now() });
      return result;
    };
  };
  wrapHistory('pushState');
  wrapHistory('replaceState');
  window.addEventListener('popstate', () => {
    actions.push({ action: 'navigate', url: location.href, at: Date.now() });
  });
  window.__pwrotRecorder = { actions };
}
"""


# "Reject all" / "necessary only" buttons of cookie-consent banners.
CONSENT_REJECT_SELECTORS = ("#onetrust-reject-all-handler",)  # OneTrust


def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value)[:80] or "page"


class PageOps:
    """Small, testable wrapper around one Playwright page."""

    def __init__(self, page, screenshot_dir: Path | None = None, timeout_ms: int = 20000):
        self.page = page
        self.screenshot_dir = screenshot_dir
        self.timeout_ms = timeout_ms

    @property
    def url(self) -> str:
        return self.page.url or ""

    def goto(
        self,
        url: str,
        wait_until: str = "domcontentloaded",
        timeout_ms: int | None = None,
    ) -> None:
        kwargs: dict = {"wait_until": wait_until}
        if timeout_ms is not None:
            kwargs["timeout"] = max(1, int(timeout_ms))
        self.page.goto(url, **kwargs)

    def wait_for_load(self, timeout_ms: int | None = None) -> None:
        try:
            self.page.wait_for_load_state("domcontentloaded", timeout=timeout_ms or 15000)
        except Exception:
            pass

    def wait_for_network(self, timeout_ms: int | None = None) -> None:
        try:
            self.page.wait_for_load_state("networkidle", timeout=timeout_ms or 8000)
        except Exception:
            pass

    def wait_for_ready(self, timeout_ms: int = 60000) -> dict:
        """Wait until the page has visible text or interactive elements."""
        deadline = time.monotonic() + max(1, timeout_ms) / 1000
        snapshot = self.snapshot()
        while time.monotonic() < deadline:
            if snapshot.get("elements") or (snapshot.get("text") or "").strip():
                return snapshot
            time.sleep(1)
            snapshot = self.snapshot()
        return snapshot

    def wait_for_inputs(self, timeout_ms: int = 60000, interval: float = 1.5) -> dict:
        """Wait for a form to render (an input field or password wording)."""
        deadline = time.monotonic() + max(1, timeout_ms) / 1000
        while True:
            snapshot = self.snapshot()
            elements = snapshot.get("elements") or []
            if any(el.get("tag") in ("input", "textarea", "select") for el in elements):
                return snapshot
            if "password" in (snapshot.get("text") or "").lower():
                return snapshot
            if time.monotonic() >= deadline:
                return snapshot
            time.sleep(interval)

    def snapshot(self) -> dict:
        try:
            return self.page.evaluate(_SNAPSHOT_JS)
        except Exception:
            return {"url": self.url, "title": "", "text": "", "elements": [], "iframes": []}

    def text(self) -> str:
        try:
            return self.page.locator("body").inner_text(timeout=5000)
        except Exception:
            return ""

    def start_recorder(self) -> None:
        """Record clicks/navigation while a human works in the page.

        Only control descriptions and URLs are captured; field values are not.
        """
        try:
            self.page.evaluate(_RECORDER_JS)
        except Exception:
            pass

    def read_recorder(self) -> list[dict]:
        try:
            actions = self.page.evaluate(
                "() => (window.__pwrotRecorder && window.__pwrotRecorder.actions) || []"
            )
        except Exception:
            return []
        return actions if isinstance(actions, list) else []

    def is_closed(self) -> bool:
        try:
            return bool(self.page.is_closed())
        except Exception:
            return True

    def has_selector(self, selector: str) -> bool:
        try:
            return self.page.locator(selector).first.is_visible(timeout=750)
        except Exception:
            return False

    def _locator(self, element_id: int):
        return self.page.locator(f'[data-pwrot-id="{element_id}"]').first

    def dismiss_consent(self) -> bool:
        """Close a cookie-consent banner with its reject / necessary-only button.

        Banners such as OneTrust overlay the page and intercept clicks on the
        login form, so every click first clears one if it is showing.
        """
        for selector in CONSENT_REJECT_SELECTORS:
            try:
                locator = self.page.locator(selector).first
                if locator.count() and locator.is_visible():
                    locator.click(timeout=3000)
                    return True
            except Exception:
                continue
        return False

    def click_id(self, element_id: int) -> None:
        self.dismiss_consent()
        locator = self._locator(element_id)
        locator.click(timeout=self.timeout_ms)

    def fill_id(self, element_id: int, value: str) -> None:
        locator = self._locator(element_id)
        try:
            locator.fill(value, timeout=self.timeout_ms)
        except Exception:
            self.dismiss_consent()
            locator.click(timeout=self.timeout_ms)
            self.page.keyboard.type(value, delay=10)

    def press_id(self, element_id: int, key: str = "Enter") -> None:
        self._locator(element_id).press(key, timeout=self.timeout_ms)

    def press_enter(self) -> None:
        self.page.keyboard.press("Enter")

    def wait(self, seconds: float) -> None:
        time.sleep(max(0.0, seconds))

    def screenshot(self, label: str) -> str:
        if self.screenshot_dir is None:
            return ""
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        path = self.screenshot_dir / f"{_safe_name(label)}-{int(time.time())}.png"
        try:
            self.page.screenshot(path=str(path), full_page=True)
            restrict_file(path)
            return str(path)
        except Exception:
            return ""

    def close(self) -> None:
        try:
            self.page.close()
        except Exception:
            pass
