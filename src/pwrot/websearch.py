from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

_MAX_BODY_BYTES = 2_000_000
_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

# Providers that need no API key. Each one is tried in order and the first
# non-empty result set wins. Search engines block bots unpredictably, so a
# failure here is always non-fatal: the caller falls back to browsing the site.
DEFAULT_PROVIDERS = ("bing", "duckduckgo")


class SearchError(RuntimeError):
    """Raised when a web search cannot be completed."""


@dataclass
class SearchResult:
    title: str
    url: str
    snippet: str = ""


def normalize_host(value: str) -> str:
    host = (value or "").strip().lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def is_same_site(host: str, site: str) -> bool:
    """True for the same domain, a subdomain, or the parent domain.

    ``tenant.example.com`` and ``icims.com`` therefore count as the
    same site, while ``icims.com.evil.example`` does not.
    """
    host = normalize_host(host)
    site = normalize_host(site)
    if not host or not site:
        return False
    return host == site or host.endswith("." + site) or site.endswith("." + host)


class _DuckDuckGoParser(HTMLParser):
    """Extract result links and snippets from DuckDuckGo's HTML endpoint."""

    def __init__(self):
        super().__init__()
        self.links: list[dict] = []
        self.snippets: list[str] = []
        self._link: dict | None = None
        self._snippet: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        classes = (attributes.get("class") or "").split()
        if tag == "a" and "result__a" in classes:
            self._link = {"href": attributes.get("href") or "", "text": []}
        elif "result__snippet" in classes:
            self._snippet = []

    def handle_data(self, data):
        if self._link is not None:
            self._link["text"].append(data)
        if self._snippet is not None:
            self._snippet.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._link is not None:
            self.links.append(self._link)
            self._link = None
        if self._snippet is not None and tag in ("a", "div", "td"):
            self.snippets.append(re.sub(r"\s+", " ", " ".join(self._snippet)).strip())
            self._snippet = None


def clean_result_url(href: str) -> str:
    """Resolve DuckDuckGo's /l/?uddg= redirect links to the real URL."""
    href = (href or "").strip()
    if not href:
        return ""
    if href.startswith("//"):
        href = "https:" + href
    parsed = urlparse(href)
    query = parse_qs(parsed.query)
    target = query.get("uddg") or query.get("u")
    if target:
        return target[0]
    return href


def parse_duckduckgo(html: str, max_results: int = 10) -> list[SearchResult]:
    parser = _DuckDuckGoParser()
    parser.feed(html)
    results: list[SearchResult] = []
    for index, link in enumerate(parser.links):
        url = clean_result_url(link["href"])
        if not url.startswith(("http://", "https://")):
            continue
        title = re.sub(r"\s+", " ", " ".join(link["text"])).strip()
        snippet = parser.snippets[index] if index < len(parser.snippets) else ""
        results.append(SearchResult(title=title, url=url, snippet=snippet))
        if len(results) >= max_results:
            break
    return results


def parse_bing_rss(xml: str, max_results: int = 10) -> list[SearchResult]:
    """Parse Bing's RSS endpoint. It is far less bot-hostile than its HTML."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return []
    results: list[SearchResult] = []
    for item in root.findall(".//item"):
        url = (item.findtext("link") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        title = re.sub(r"\s+", " ", item.findtext("title") or "").strip()
        description = item.findtext("description") or ""
        snippet = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", description)).strip()
        results.append(SearchResult(title=title, url=url, snippet=snippet))
        if len(results) >= max_results:
            break
    return results


def _fetch(url: str, timeout: int, accept: str = "text/html,application/xhtml+xml") -> str:
    request = Request(
        url,
        headers={
            "User-Agent": _USER_AGENT,
            "Accept": accept,
            "Accept-Language": "en-US,en;q=0.9",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed host
            body = response.read(_MAX_BODY_BYTES)
    except Exception as exc:  # noqa: BLE001 - surfaced as a search failure
        raise SearchError(f"search request failed: {exc}") from exc
    return body.decode("utf-8", errors="replace")


class WebSearcher:
    """Keyless search client with per-provider fallback.

    ``provider='auto'`` tries Bing RSS first (most reliable without a key),
    then DuckDuckGo's HTML endpoint. Callers must treat results as untrusted
    hints: only same-site URLs may ever receive credentials.
    """

    def __init__(
        self,
        provider: str = "auto",
        timeout: int = 10,
        max_results: int = 8,
    ):
        self.provider = (provider or "auto").strip().lower()
        self.timeout = max(1, int(timeout))
        self.max_results = max(1, int(max_results))
        if self.provider == "auto":
            self.providers = list(DEFAULT_PROVIDERS)
        else:
            self.providers = [self.provider]

    def search(self, query: str) -> list[SearchResult]:
        if not query.strip():
            return []
        errors: list[str] = []
        succeeded = False
        for provider in self.providers:
            try:
                results = self._search_with(provider, query)
            except SearchError as exc:
                errors.append(str(exc))
                continue
            succeeded = True
            if results:
                return results[: self.max_results]
        if errors and not succeeded:
            raise SearchError("; ".join(errors))
        return []

    def _search_with(self, provider: str, query: str) -> list[SearchResult]:
        if provider == "bing":
            return self._bing(query)
        if provider == "duckduckgo":
            return self._duckduckgo(query)
        raise SearchError(f"unsupported search provider: {provider}")

    def _bing(self, query: str) -> list[SearchResult]:
        url = "https://www.bing.com/search?" + urlencode(
            {
                "q": query,
                "format": "rss",
                "mkt": "en-US",
                "cc": "US",
                "setlang": "en-US",
            }
        )
        body = _fetch(
            url,
            self.timeout,
            accept="application/rss+xml,application/xml,text/xml",
        )
        return parse_bing_rss(body, max_results=self.max_results)

    def _duckduckgo(self, query: str) -> list[SearchResult]:
        url = "https://html.duckduckgo.com/html/?" + urlencode({"q": query})
        body = _fetch(url, self.timeout)
        return parse_duckduckgo(body, max_results=self.max_results)


_PATH_WEIGHTS = {
    "password": 8,
    "security": 6,
    "account": 4,
    "settings": 4,
    "preferences": 3,
    "reset": 3,
    "profile": 2,
    "privacy": 2,
    "signin": 1,
    "login": 1,
    "support": 1,
    "help": 1,
}
_NEGATIVE_WORDS = ("blog", "news", "forum", "community", "press", "status", "careers")


def score_result(result: SearchResult, site: str) -> int:
    parsed = urlparse(result.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return -1000
    haystack = f"{parsed.path} {parsed.query} {result.title} {result.snippet}".lower()
    score = 0
    if is_same_site(parsed.hostname, site):
        score += 20
    if parsed.scheme == "https":
        score += 2
    for word, weight in _PATH_WEIGHTS.items():
        if word in haystack:
            score += weight
    if "change password" in haystack or "change-password" in haystack:
        score += 6
    for word in _NEGATIVE_WORDS:
        if word in haystack:
            score -= 4
    return score


def rank_results(results: list[SearchResult], site: str) -> list[SearchResult]:
    """Sort candidates by usefulness, most promising first."""
    usable = [result for result in results if score_result(result, site) > -1000]
    return sorted(usable, key=lambda result: score_result(result, site), reverse=True)
