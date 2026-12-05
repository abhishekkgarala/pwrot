from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.websearch import (  # noqa: E402
    SearchError,
    SearchResult,
    WebSearcher,
    clean_result_url,
    is_same_site,
    normalize_host,
    parse_bing_rss,
    parse_duckduckgo,
    rank_results,
    score_result,
)

SAMPLE = """
<div class="result results_links">
  <a rel="nofollow" class="result__a"
     href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fsettings%2Fsecurity">
    Example account security
  </a>
  <a class="result__snippet">Change your password and review sign-in activity.</a>
</div>
<div class="result results_links">
  <a rel="nofollow" class="result__a"
     href="https://example.com/blog/password-tips">
    Password tips blog
  </a>
  <a class="result__snippet">A marketing blog post, not account settings.</a>
</div>
<div class="result results_links">
  <a rel="nofollow" class="result__a"
     href="https://help.example.net/change-password">
    How to change your password
  </a>
  <a class="result__snippet">External help center article.</a>
</div>
"""


class TestUrlHelpers(unittest.TestCase):
    def test_normalize_host(self):
        self.assertEqual(normalize_host("WWW.Example.com."), "example.com")
        self.assertEqual(normalize_host(""), "")

    def test_same_site(self):
        self.assertTrue(is_same_site("example.com", "example.com"))
        self.assertTrue(is_same_site("www.example.com", "example.com"))
        self.assertTrue(is_same_site("support.example.com", "example.com"))
        self.assertTrue(is_same_site("icims.com", "tenant.icims.com"))
        self.assertFalse(is_same_site("example.com.evil.net", "example.com"))
        self.assertFalse(is_same_site("evil.net", "example.com"))
        self.assertFalse(is_same_site("", "example.com"))

    def test_clean_redirect_url(self):
        href = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fsecurity"
        self.assertEqual(clean_result_url(href), "https://example.com/security")
        self.assertEqual(
            clean_result_url("https://example.com/security"),
            "https://example.com/security",
        )
        self.assertEqual(clean_result_url(""), "")


class TestParser(unittest.TestCase):
    def test_parse_links_and_snippets(self):
        results = parse_duckduckgo(SAMPLE)
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0].url, "https://example.com/settings/security")
        self.assertIn("security", results[0].title.lower())
        self.assertIn("Change your password", results[0].snippet)
        self.assertEqual(results[1].url, "https://example.com/blog/password-tips")

    def test_parser_honours_max_results(self):
        results = parse_duckduckgo(SAMPLE, max_results=2)
        self.assertEqual(len(results), 2)


class TestRanking(unittest.TestCase):
    def test_same_site_password_page_wins(self):
        results = [
            SearchResult("Password tips blog", "https://example.com/blog/password-tips"),
            SearchResult("Account security", "https://example.com/settings/security"),
            SearchResult("How to change password", "https://help.example.net/change-password"),
        ]
        ranked = rank_results(results, "example.com")
        self.assertEqual(ranked[0].url, "https://example.com/settings/security")

    def test_external_result_still_scores_positive(self):
        result = SearchResult("Change password", "https://help.example.net/change-password")
        self.assertGreater(score_result(result, "example.com"), 0)

    def test_non_http_urls_are_dropped(self):
        result = SearchResult("Bad", "javascript:alert(1)")
        self.assertEqual(rank_results([result], "example.com"), [])


class TestSearcher(unittest.TestCase):
    def test_unknown_provider_raises(self):
        with self.assertRaises(SearchError):
            WebSearcher(provider="unknown").search("example.com change password")

    def test_blank_query_returns_nothing(self):
        self.assertEqual(WebSearcher().search("   "), [])

    def test_auto_falls_back_when_first_provider_fails(self):
        searcher = WebSearcher(provider="auto")
        expected = [SearchResult("Security", "https://example.com/settings/security")]

        def boom(_query):
            raise SearchError("blocked")

        with patch.object(searcher, "_bing", boom):
            with patch.object(searcher, "_duckduckgo", lambda _query: expected):
                self.assertEqual(searcher.search("example.com"), expected)

    def test_auto_falls_back_when_first_provider_is_empty(self):
        searcher = WebSearcher(provider="auto")
        expected = [SearchResult("Security", "https://example.com/settings/security")]
        with patch.object(searcher, "_bing", lambda _query: []):
            with patch.object(searcher, "_duckduckgo", lambda _query: expected):
                self.assertEqual(searcher.search("example.com"), expected)

    def test_auto_raises_only_when_every_provider_errors(self):
        searcher = WebSearcher(provider="auto")

        def boom(_query):
            raise SearchError("blocked")

        with patch.object(searcher, "_bing", boom):
            with patch.object(searcher, "_duckduckgo", boom):
                with self.assertRaises(SearchError):
                    searcher.search("example.com")

    def test_auto_returns_empty_when_providers_have_no_results(self):
        searcher = WebSearcher(provider="auto")
        with patch.object(searcher, "_bing", lambda _query: []):
            with patch.object(searcher, "_duckduckgo", lambda _query: []):
                self.assertEqual(searcher.search("example.com"), [])


BING_RSS = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Account security</title>
    <link>https://example.com/settings/security</link>
    <description>Change your password and review &lt;b&gt;sign-in&lt;/b&gt; activity.</description>
  </item>
  <item>
    <title>Help article</title>
    <link>https://support.example.com/password</link>
    <description>How to reset a password.</description>
  </item>
</channel></rss>
"""


class TestBingParser(unittest.TestCase):
    def test_parses_titles_links_and_strips_markup(self):
        results = parse_bing_rss(BING_RSS)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].url, "https://example.com/settings/security")
        self.assertEqual(results[0].title, "Account security")
        self.assertEqual(results[0].snippet, "Change your password and review sign-in activity.")

    def test_honours_max_results(self):
        self.assertEqual(len(parse_bing_rss(BING_RSS, max_results=1)), 1)

    def test_malformed_xml_returns_empty(self):
        self.assertEqual(parse_bing_rss("<rss><channel>"), [])

    def test_ignores_non_http_links(self):
        xml = (
            "<rss><channel><item><title>x</title>"
            "<link>javascript:alert(1)</link></item></channel></rss>"
        )
        self.assertEqual(parse_bing_rss(xml), [])


if __name__ == "__main__":
    unittest.main()
