from __future__ import annotations

import email
import imaplib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.header import decode_header, make_header
from email.utils import parsedate_to_datetime
from html import unescape
from urllib.parse import urlparse

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class GmailError(RuntimeError):
    """Raised when IMAP access or message parsing fails."""


def _imap_date(value: datetime) -> str:
    """Format an IMAP date in English regardless of the OS locale."""
    return f"{value.day:02d}-{_MONTHS[value.month - 1]}-{value.year}"


@dataclass
class MailMessage:
    uid: str
    subject: str
    sender: str
    date: datetime | None
    text: str
    message_id: str = ""


def _decode_header(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def _html_to_text(value: str) -> str:
    value = re.sub(r"(?is)<(script|style).*?</\1>", " ", value)

    def keep_link(match: re.Match) -> str:
        href = unescape(match.group(1))
        text = re.sub(r"<[^>]+>", " ", match.group(2))
        return f" {text} {href} "

    # Bare URLs in href attributes would otherwise be stripped with the tags.
    value = re.sub(
        r"(?is)<a\b[^>]*?href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
        keep_link,
        value,
    )
    value = re.sub(r"(?s)<[^>]+>", " ", value)
    return re.sub(r"\s+", " ", unescape(value)).strip()


class GmailClient:
    """Read-only Gmail IMAP client used to fetch OTP codes and reset links."""

    def __init__(
        self,
        address: str,
        app_password: str,
        host: str = "imap.gmail.com",
        folder: str = "INBOX",
        port: int = 993,
    ):
        if not address or not app_password:
            raise GmailError("Gmail address and App Password are required")
        self.address = address
        # Google shows app passwords in groups of four; spaces are formatting only.
        self.app_password = "".join(str(app_password).split())
        self.host = host
        self.folder = folder
        self.port = port
        self._imap: imaplib.IMAP4_SSL | None = None

    # -- lifecycle ---------------------------------------------------------
    def connect(self) -> GmailClient:
        try:
            self._imap = imaplib.IMAP4_SSL(self.host, self.port, timeout=30)
        except OSError as exc:
            raise GmailError(f"Cannot reach {self.host}: {exc}") from exc
        try:
            self._imap.login(self.address, self.app_password)
        except imaplib.IMAP4.error as exc:
            raise GmailError(
                "Gmail login failed. Use a Google App Password (2-Step Verification "
                "must be on), not your normal account password."
            ) from exc
        try:
            # readonly=True prevents the agent from marking mail as read.
            self._imap.select(self._folder_arg(), readonly=True)
        except imaplib.IMAP4.error as exc:
            raise GmailError(f"Cannot open mailbox '{self.folder}': {exc}") from exc
        return self

    def _folder_arg(self) -> str:
        if any(ch in self.folder for ch in ' "()'):
            return '"' + self.folder.replace('"', r'\"') + '"'
        return self.folder

    def close(self) -> None:
        if self._imap is None:
            return
        try:
            self._imap.logout()
        except Exception:
            pass
        finally:
            self._imap = None

    def __enter__(self) -> GmailClient:
        return self.connect()

    def __exit__(self, *_exc) -> None:
        self.close()

    # -- reading -----------------------------------------------------------
    def fetch(
        self,
        since: datetime | None = None,
        sender: str | None = None,
        subject_re: str | None = None,
        limit: int = 10,
    ) -> list[MailMessage]:
        if self._imap is None:
            raise GmailError("Gmail client is not connected")

        criteria: list[str] = []
        if since is not None:
            criteria.append(f'SINCE "{_imap_date(since)}"')
        if sender:
            criteria.append(f'FROM "{sender}"')

        try:
            typ, data = self._imap.search(None, *criteria) if criteria else self._imap.search(None, "ALL")
        except imaplib.IMAP4.error as exc:
            raise GmailError(f"IMAP search failed: {exc}") from exc
        if typ != "OK" or not data or not data[0]:
            return []

        ids = data[0].split()[-500:]
        found: list[MailMessage] = []
        for uid in reversed(ids):
            if len(found) >= limit:
                break
            try:
                typ, raw = self._imap.fetch(uid, "(RFC822)")
            except imaplib.IMAP4.error:
                continue
            if typ != "OK" or not raw or not isinstance(raw[0], tuple):
                continue
            message = email.message_from_bytes(raw[0][1])
            parsed = self._to_message(uid.decode("ascii", "ignore"), message)
            if since is not None and parsed.date is not None:
                # IMAP SINCE is date-granular; allow a little clock skew.
                if parsed.date < since - timedelta(minutes=10):
                    continue
            if sender and sender.lower() not in parsed.sender.lower():
                continue
            if subject_re and not re.search(subject_re, parsed.subject, re.I):
                continue
            found.append(parsed)
        found.sort(key=lambda m: m.date or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        return found

    @staticmethod
    def _to_message(uid: str, message: email.message.Message) -> MailMessage:
        subject = _decode_header(message.get("Subject"))
        sender = _decode_header(message.get("From"))
        date: datetime | None = None
        raw_date = message.get("Date")
        if raw_date:
            try:
                date = parsedate_to_datetime(raw_date)
                if date.tzinfo is None:
                    date = date.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                date = None
        return MailMessage(
            uid=uid,
            subject=subject,
            sender=sender,
            date=date,
            text=_body_text(message),
            message_id=(message.get("Message-ID") or "").strip(),
        )


def _body_text(message: email.message.Message) -> str:
    plain: list[str] = []
    html: list[str] = []
    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        disposition = (part.get("Content-Disposition") or "").lower()
        if "attachment" in disposition:
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            text = payload.decode("utf-8", errors="replace")
        if content_type == "text/plain":
            plain.append(text)
        else:
            html.append(text)
    parts: list[str] = []
    if plain:
        parts.extend(plain)
    if html:
        parts.extend(_html_to_text(part) for part in html)
    return "\n".join(parts)


def extract_first(texts: Iterable[str], pattern: str) -> str | None:
    """Return the first regex match (group 1 when present) across texts."""
    compiled = re.compile(pattern, re.I | re.S)
    for text in texts:
        match = compiled.search(text or "")
        if match:
            return match.group(1) if match.groups() else match.group(0)
    return None


_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def extract_links(texts: Iterable[str]) -> list[str]:
    """Return every unique http(s) URL found across the texts, in order."""
    candidates: list[str] = []
    for text in texts:
        for raw in _URL_RE.findall(unescape(text or "")):
            url = raw.rstrip(".,;:!?").replace("&amp;", "&")
            if url not in candidates:
                candidates.append(url)
    return candidates


def extract_link(texts: Iterable[str], domain: str | None = None) -> str | None:
    """Find an http(s) URL, preferring one whose host belongs to `domain`."""
    candidates = extract_links(texts)
    if not candidates:
        return None
    if domain:
        domain = domain.lower()
        for url in candidates:
            host = (urlparse(url).hostname or "").lower()
            if host == domain or host.endswith("." + domain):
                return url
    return candidates[0]
