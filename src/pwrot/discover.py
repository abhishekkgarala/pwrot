from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlunparse

from .websearch import is_same_site

# Links that change or remove the account must never be followed by a crawler.
_BLOCKED_WORDS = (
    "log out",
    "logout",
    "sign out",
    "signout",
    "delete",
    "deactivate",
    "unsubscribe",
    "remove account",
    "close account",
    "cancel account",
    "cancel subscription",
)

# Same intent words the heuristics already use for change-password pages.
_KEYWORDS = {
    "password": 10,
    "security": 8,
    "account": 6,
    "settings": 6,
    "preferences": 4,
    "profile": 3,
    "privacy": 2,
    "signin": 1,
    "sign in": 1,
    "login": 1,
    "log in": 1,
}

_IGNORED_PREFIXES = ("mailto:", "tel:", "javascript:", "data:", "#")


@dataclass(frozen=True)
class Candidate:
    url: str
    text: str
    score: int


def normalize_url(url: str) -> str:
    """Normalize for de-duplication; fragments and a trailing slash are noise."""
    parsed = urlparse((url or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    path = parsed.path.rstrip("/") or "/"
    return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), path, "", parsed.query, ""))


def _element_text(element: dict) -> str:
    parts = [
        str(element.get(key) or "")
        for key in ("text", "aria", "name", "title", "value")
    ]
    return " ".join(part for part in parts if part).strip()


def is_blocked_link(href: str, text: str) -> bool:
    haystack = f"{href} {text}".lower()
    return any(word in haystack for word in _BLOCKED_WORDS)


def score_link(href: str, text: str) -> int:
    haystack = f"{href} {text}".lower()
    score = 0
    for word, weight in _KEYWORDS.items():
        if word in haystack:
            score += weight
    return score


def extract_candidates(
    elements: list[dict],
    page_url: str,
    site: str,
    max_candidates: int = 8,
) -> list[Candidate]:
    """Pick same-site links that look like account/security navigation.

    Only URLs are returned; input values and passwords are never read. Links
    that could log out or delete the account are excluded.
    """
    current = normalize_url(page_url)
    best: dict[str, Candidate] = {}
    for element in elements or []:
        if element.get("tag") != "a":
            continue
        href = str(element.get("href") or "").strip()
        if not href or href.lower().startswith(_IGNORED_PREFIXES):
            continue
        text = _element_text(element)
        if is_blocked_link(href, text):
            continue
        absolute = urljoin(page_url, href)
        parsed = urlparse(absolute)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        if not is_same_site(parsed.hostname, site):
            continue
        key = normalize_url(absolute)
        if not key or key == current:
            continue
        score = score_link(href, text)
        if score <= 0:
            continue
        candidate = Candidate(url=absolute.split("#", 1)[0], text=text, score=score)
        previous = best.get(key)
        if previous is None or candidate.score > previous.score:
            best[key] = candidate
    ordered = sorted(best.values(), key=lambda item: (-item.score, len(item.url)))
    return ordered[: max(1, int(max_candidates))]
