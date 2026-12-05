from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse, urlunparse

from .security import restrict_file

_MAX_ACTIONS = 40
_EMAIL_RE = re.compile(r"[^/?#@\s]+@[^/?#@\s]+")
# Learned navigation is deliberately allowlisted. A path is kept only while
# every segment is a known account/security word; anything else reduces the
# saved hint to the site origin. This is stricter than trying to recognize
# every possible token format.
_SAFE_PATH_SEGMENTS = frozenset(
    {
        "2fa",
        "account",
        "account-settings",
        "accounts",
        "advanced",
        "auth",
        "authentication",
        "change",
        "change-password",
        "change_password",
        "connected-accounts",
        "dashboard",
        "details",
        "devices",
        "edit",
        "email",
        "emails",
        "general",
        "home",
        "identity",
        "index",
        "login",
        "manage",
        "manage-account",
        "me",
        "mfa",
        "my",
        "my-account",
        "notifications",
        "overview",
        "password",
        "password-settings",
        "passwords",
        "personal",
        "personal-info",
        "personal-information",
        "preferences",
        "privacy",
        "profile",
        "security",
        "security-settings",
        "sessions",
        "settings",
        "sign-in",
        "sign_in",
        "signin",
        "two-factor",
        "two-factor-authentication",
        "update",
        "update-password",
        "user",
        "users",
    }
)

# Only these keys are persisted. Values typed into the page are never recorded,
# so passwords, OTP codes and CAPTCHA answers cannot leak into the file.
_ACTION_KEYS = (
    "action",
    "tag",
    "type",
    "id",
    "name",
    "text",
    "aria",
    "placeholder",
    "selector",
    "url",
)


class RecipeError(RuntimeError):
    """Raised when the learned-sites file cannot be read or written."""


def normalize_site(site: str) -> str:
    """Return a stable key for a domain (lower-case, no ``www.``)."""
    value = (site or "").strip().lower().rstrip(".")
    return value[4:] if value.startswith("www.") else value


def same_origin(url: str, reference: str) -> bool:
    left = urlparse(url)
    right = urlparse(reference)
    if not left.netloc or not right.netloc:
        return False
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)


def sanitize_navigation_url(url: str) -> str:
    """Return a URL safe to persist as a navigation hint.

    Query strings and fragments are dropped because they routinely contain
    reset tokens, OTPs, session ids and signed parameters. Only path segments
    from a small account/security allowlist are retained, after percent
    decoding. Any other segment truncates the path, and unsafe schemes or
    malformed hosts return an empty string. The result is still useful for
    revisiting normal account/security pages without retaining reset tokens,
    encoded emails, UUIDs, or arbitrary opaque identifiers.
    """
    value = (url or "").strip()
    if not value:
        return ""
    try:
        parsed = urlparse(value)
    except ValueError:
        return ""
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    if not parsed.hostname:
        return ""

    # Remove any "user:password@" prefix while keeping host and port.
    netloc = parsed.netloc.rsplit("@", 1)[-1].strip()
    if not netloc or any(char.isspace() or ord(char) < 32 for char in netloc):
        return ""

    kept: list[str] = []
    for segment in parsed.path.split("/"):
        if not segment:
            kept.append(segment)
            continue
        try:
            decoded = unquote(segment).strip()
        except ValueError:
            break
        candidate = decoded.lower()
        if (
            not decoded
            or candidate not in _SAFE_PATH_SEGMENTS
            or _EMAIL_RE.search(decoded)
        ):
            break
        kept.append(decoded)
    path = "/".join(kept)
    return urlunparse((parsed.scheme.lower(), netloc, path, "", "", ""))


def _clean_action(raw: dict) -> dict:
    action = {}
    for key in _ACTION_KEYS:
        value = raw.get(key)
        if value is None or value == "":
            continue
        if key == "url":
            value = sanitize_navigation_url(str(value))
            if not value:
                continue
        elif key in {"text", "aria", "placeholder", "name", "id", "selector"}:
            value = str(value)[:200]
        action[key] = value
    if action.get("type") == "password":
        # A defensive guard: the recorder never reads input values, and a
        # password field's text must never be persisted either.
        action.pop("text", None)
    return action


def sanitize_actions(raw_actions) -> list[dict]:
    """Keep only descriptive keys and collapse consecutive duplicates."""
    cleaned: list[dict] = []
    if not isinstance(raw_actions, list):
        return cleaned
    for raw in raw_actions:
        if not isinstance(raw, dict):
            continue
        action = _clean_action(raw)
        if not action.get("action"):
            continue
        if cleaned and cleaned[-1] == action:
            continue
        cleaned.append(action)
        if len(cleaned) >= _MAX_ACTIONS:
            break
    return cleaned


class RecipeStore:
    """One JSON file of per-site, human-assisted navigation hints.

    The file holds instructions (where the human ended up, which controls were
    used) but never credentials or one-time codes.
    """

    VERSION = 1

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._sites: dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RecipeError(f"Cannot read {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise RecipeError(f"{self.path} must contain a JSON object")
        sites = data.get("sites")
        if isinstance(sites, dict):
            self._sites = {
                normalize_site(str(key)): self._clean_entry(value)
                for key, value in sites.items()
                if isinstance(value, dict)
            }

    @staticmethod
    def _clean_entry(value: dict) -> dict:
        entry = dict(value)
        entry["resolved_url"] = sanitize_navigation_url(
            str(entry.get("resolved_url") or "")
        )
        entry["actions"] = sanitize_actions(entry.get("actions"))
        return entry

    def get(self, site: str) -> dict | None:
        return self._sites.get(normalize_site(site))

    def record(
        self,
        site: str,
        *,
        reason: str,
        resolved_url: str = "",
        actions=None,
        note: str = "",
    ) -> dict:
        key = normalize_site(site)
        if not key:
            raise RecipeError("Cannot record a recipe without a site name")
        previous = self._sites.get(key) or {}
        cleaned = sanitize_actions(actions)
        if not cleaned:
            # A full page navigation wipes the in-page recorder; keep the
            # controls learned on the previous attempt instead.
            previous_actions = previous.get("actions")
            if isinstance(previous_actions, list):
                cleaned = previous_actions
        entry = {
            "reason": str(reason or "")[:300],
            "resolved_url": (
                sanitize_navigation_url(resolved_url)
                or sanitize_navigation_url(previous.get("resolved_url") or "")
            ),
            "actions": cleaned,
            "note": str(note or "")[:300],
            "count": int(previous.get("count", 0)) + 1,
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        self._sites[key] = entry
        self.save()
        return entry

    def save(self) -> Path:
        payload = {"version": self.VERSION, "sites": self._sites}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            restrict_file(tmp)
            handle.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        os.replace(tmp, self.path)
        restrict_file(self.path)
        return self.path

    def summary(self, site: str) -> str:
        """One-line hint suitable for a log line."""
        entry = self.get(site)
        if not entry:
            return ""
        parts = []
        if entry.get("resolved_url"):
            parts.append(f"page {entry['resolved_url']}")
        if entry.get("reason"):
            parts.append(f"last blocker: {entry['reason']}")
        clicks = [
            action.get("text") or action.get("name") or action.get("selector")
            for action in entry.get("actions", [])
            if action.get("action") == "click"
        ]
        clicks = [item for item in clicks if item]
        if clicks:
            parts.append("used: " + " -> ".join(clicks[:6]))
        return "; ".join(parts)
