from __future__ import annotations

import re
import time
from datetime import datetime, timedelta
from urllib.parse import urlparse

from .gmail_imap import GmailClient, GmailError, extract_links


class MailError(RuntimeError):
    """Raised when the mailbox cannot be read."""


_OTP_PATTERNS = [
    re.compile(r"(?:code|otp|passcode|pin|verification)[^\d]{0,24}(\d{4,8})", re.I),
    re.compile(r"\b(\d{6})\b"),
    re.compile(r"\b(\d{4,8})\b"),
]
_SUCCESS_TEXT = re.compile(
    r"(password (?:has been |was )?(?:changed|updated|reset|set)|successfully "
    r"(?:changed|updated|reset)|your password (?:is|has been) (?:now )?(?:changed|updated))",
    re.I,
)
_UNSUBSCRIBE = re.compile(r"(unsubscribe|privacy|terms|help|support|preferences|abuse)", re.I)
_RESET_HINT = re.compile(r"(reset|verify|confirm|token|activate|password|signin|sign-in)", re.I)


def extract_code(text: str) -> str | None:
    """Find a 4-8 digit code, preferring one next to a code/OTP label."""
    for index, pattern in enumerate(_OTP_PATTERNS):
        for match in pattern.finditer(text or ""):
            value = match.group(1)
            if len(value) < 4:
                continue
            if index > 0 and 1900 <= int(value) <= 2100:
                continue
            return value
    return None


class Mailbox:
    """Read-only Gmail helper for OTPs, reset links and confirmations."""

    def __init__(
        self,
        client: GmailClient,
        log=print,
        lookback_seconds: int = 300,
        poll_seconds: float = 4.0,
    ):
        self.client = client
        self.log = log
        self.lookback_seconds = max(0, int(lookback_seconds))
        self.poll_seconds = max(0.5, float(poll_seconds))

    def close(self) -> None:
        self.client.close()

    def _since(self, started: datetime) -> datetime:
        return started - timedelta(seconds=self.lookback_seconds)

    @staticmethod
    def _matches(message, domain: str) -> bool:
        if not domain:
            return True
        domain = domain.lower().removeprefix("www.")
        hay = f"{message.sender} {message.subject} {message.text}".lower()
        if domain in hay:
            return True
        parts = domain.split(".")
        if len(parts) >= 2 and ".".join(parts[-2:]) in hay:
            return True
        return False

    def _messages(self, domain: str, started: datetime) -> list:
        try:
            messages = self.client.fetch(since=self._since(started), limit=10)
        except GmailError as exc:
            raise MailError(str(exc)) from exc
        return [message for message in messages if self._matches(message, domain)]

    def wait_for_otp(self, domain: str, started: datetime, timeout: int = 180) -> str | None:
        deadline = time.monotonic() + max(1, timeout)
        self.log(f"  waiting for an OTP email for {domain} (up to {timeout}s)")
        while time.monotonic() < deadline:
            for message in self._messages(domain, started):
                code = extract_code(message.text)
                if code:
                    self.log("  OTP received")
                    return code
            time.sleep(self.poll_seconds)
        return None

    def wait_for_link(self, domain: str, started: datetime, timeout: int = 180) -> str | None:
        deadline = time.monotonic() + max(1, timeout)
        self.log(f"  waiting for a reset link for {domain} (up to {timeout}s)")
        while time.monotonic() < deadline:
            for message in self._messages(domain, started):
                link = self._pick_link(message.text, domain)
                if link:
                    self.log("  reset link received")
                    return link
            time.sleep(self.poll_seconds)
        return None

    @staticmethod
    def _pick_link(text: str, domain: str) -> str | None:
        links = [link for link in extract_links([text]) if not _UNSUBSCRIBE.search(link)]
        if not links:
            return None
        domain = domain.lower().removeprefix("www.")
        same_site = []
        for link in links:
            try:
                host = urlparse(link).hostname or ""
            except ValueError:
                continue
            host = host.lower().removeprefix("www.")
            if host == domain or host.endswith("." + domain):
                same_site.append(link)
        # Never return an off-site reset link: it could be a phishing URL and
        # the browser would otherwise navigate to it with account context.
        for link in same_site:
            if _RESET_HINT.search(link):
                return link
        return same_site[0] if same_site else None

    def wait_for_confirmation(
        self, domain: str, started: datetime, timeout: int = 60
    ) -> bool:
        deadline = time.monotonic() + max(1, timeout)
        while time.monotonic() < deadline:
            for message in self._messages(domain, started):
                if _SUCCESS_TEXT.search(f"{message.subject} {message.text}"):
                    self.log("  confirmation email received")
                    return True
            time.sleep(self.poll_seconds)
        return False
