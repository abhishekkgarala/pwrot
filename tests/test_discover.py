from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.discover import (  # noqa: E402
    extract_candidates,
    is_blocked_link,
    normalize_url,
    score_link,
)


def anchor(text: str, href: str, aria: str = "") -> dict:
    return {"tag": "a", "text": text, "href": href, "aria": aria}


class TestNormalizeUrl(unittest.TestCase):
    def test_strips_fragment_and_trailing_slash(self):
        self.assertEqual(
            normalize_url("HTTPS://Example.com/Account/#top"),
            "https://example.com/Account",
        )

    def test_keeps_query(self):
        self.assertEqual(
            normalize_url("https://example.com/settings?tab=security"),
            "https://example.com/settings?tab=security",
        )

    def test_rejects_relative_and_empty(self):
        self.assertEqual(normalize_url("/account"), "")
        self.assertEqual(normalize_url(""), "")


class TestBlockedLinks(unittest.TestCase):
    def test_logout_and_delete_are_blocked(self):
        self.assertTrue(is_blocked_link("/logout", "Sign out"))
        self.assertTrue(is_blocked_link("/account/delete", "Delete account"))
        self.assertTrue(is_blocked_link("/settings", "Deactivate account"))
        self.assertTrue(is_blocked_link("/billing", "Cancel subscription"))

    def test_normal_account_link_is_allowed(self):
        self.assertFalse(is_blocked_link("/settings/security", "Security settings"))


class TestScoring(unittest.TestCase):
    def test_password_outranks_profile(self):
        self.assertGreater(
            score_link("/account/password", "Change password"),
            score_link("/profile", "Profile"),
        )

    def test_unrelated_link_scores_zero(self):
        self.assertEqual(score_link("/pricing", "Pricing"), 0)


class TestExtractCandidates(unittest.TestCase):
    def test_finds_same_site_account_links(self):
        elements = [
            anchor("Account settings", "/account"),
            anchor("Security", "/settings/security"),
            anchor("Pricing", "/pricing"),
            anchor("Help", "https://help.other.net/password"),
        ]
        candidates = extract_candidates(elements, "https://example.com/dashboard", "example.com")
        urls = [candidate.url for candidate in candidates]
        self.assertIn("https://example.com/account", urls)
        self.assertIn("https://example.com/settings/security", urls)
        self.assertNotIn("https://example.com/pricing", urls)
        self.assertNotIn("https://help.other.net/password", urls)

    def test_ranks_password_page_first(self):
        elements = [
            anchor("Profile", "/profile"),
            anchor("Change password", "/account/password"),
            anchor("Settings", "/settings"),
        ]
        candidates = extract_candidates(elements, "https://example.com", "example.com")
        self.assertEqual(candidates[0].url, "https://example.com/account/password")

    def test_excludes_current_page_and_fragments(self):
        elements = [
            anchor("Security", "/dashboard"),
            anchor("Security", "#security"),
            anchor("Security", "javascript:void(0)"),
            anchor("Security", "mailto:help@example.com"),
        ]
        self.assertEqual(
            extract_candidates(elements, "https://example.com/dashboard", "example.com"),
            [],
        )

    def test_excludes_logout_and_delete(self):
        elements = [
            anchor("Sign out", "/logout"),
            anchor("Delete account", "/account/delete"),
        ]
        self.assertEqual(
            extract_candidates(elements, "https://example.com", "example.com"),
            [],
        )

    def test_deduplicates_and_respects_limit(self):
        elements = [
            anchor("Password", "/a/password"),
            anchor("Password again", "/a/password"),
            anchor("Security", "/b/security"),
            anchor("Account", "/c/account"),
        ]
        candidates = extract_candidates(
            elements, "https://example.com", "example.com", max_candidates=2
        )
        self.assertEqual(len(candidates), 2)
        self.assertEqual(len({candidate.url for candidate in candidates}), 2)

    def test_uses_aria_label_when_text_is_empty(self):
        elements = [anchor("", "/settings/security", aria="Security settings")]
        candidates = extract_candidates(elements, "https://example.com", "example.com")
        self.assertEqual(candidates[0].url, "https://example.com/settings/security")


if __name__ == "__main__":
    unittest.main()
