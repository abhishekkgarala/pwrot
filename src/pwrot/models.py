from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from urllib.parse import urlparse


class Status(str, Enum):
    """Outcome of one CSV row."""

    PENDING = "pending"
    UPDATED = "updated"
    NEEDS_HUMAN = "needs human"
    FAILED = "failed"
    SKIPPED = "skipped"
    DRY_RUN = "dry run"


@dataclass
class Credential:
    """One login read from the input CSV."""

    id: str
    site: str
    url: str
    username: str
    password: str
    notes: str = ""
    totp: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def email(self) -> str:
        return self.username if "@" in self.username else ""


@dataclass
class AccountResult:
    """One row of the JSON report."""

    site: str
    url: str
    username: str
    old_password: str = ""
    new_password: str = ""
    status: Status = Status.PENDING
    reason: str = ""
    screenshot: str = ""
    verified: bool = False
    updated_at: datetime | None = None

    def to_dict(self, include_passwords: bool = False) -> dict:
        payload = {
            "site": self.site,
            "url": self.url,
            "username": self.username,
            "status": self.status.value,
            "reason": self.reason,
            "verified": self.verified,
            "screenshot": self.screenshot,
            "updated_at": self.updated_at.isoformat(timespec="seconds") if self.updated_at else "",
        }
        if include_passwords:
            payload["old_password"] = self.old_password
            payload["new_password"] = self.new_password
        return payload


def domain_from_url(url: str) -> str:
    """Return a bare hostname from a URL, tolerating missing schemes."""
    if not url:
        return ""
    value = url.strip()
    if "://" not in value:
        value = "https://" + value
    try:
        host = urlparse(value).hostname or ""
    except ValueError:
        return ""
    return host.lower().removeprefix("www.").rstrip(".")
