from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.recipes import (  # noqa: E402
    RecipeError,
    RecipeStore,
    normalize_site,
    same_origin,
    sanitize_actions,
    sanitize_navigation_url,
)


class TestNavigationSanitizer(unittest.TestCase):
    def test_drops_query_fragment_and_userinfo(self):
        self.assertEqual(
            sanitize_navigation_url(
                "https://user:pass@example.com/settings/security?token=abc#top"
            ),
            "https://example.com/settings/security",
        )

    def test_truncates_reset_token_path(self):
        self.assertEqual(
            sanitize_navigation_url("https://example.com/reset/abc123"),
            "https://example.com",
        )
        self.assertEqual(
            sanitize_navigation_url("https://example.com/password-reset/abc123"),
            "https://example.com",
        )

    def test_rejects_common_token_formats(self):
        samples = [
            "https://example.com/confirm/abcdef0123456789abcdef0123456789",
            "https://example.com/s/abcdef0123456789abcdef0123456789",
            f"https://example.com/s/{'A' * 64}",
            "https://example.com/set-new-password/abcdef0123456789abcdef0123456789",
            "https://example.com/set-new-password/550e8400-e29b-41d4-a716-446655440000",
            "https://example.com/s/sixtyfourcharacterallalphabetictokenwithoutdigitsatall",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertEqual(
                    sanitize_navigation_url(sample),
                    "https://example.com",
                )

    def test_rejects_percent_encoded_email_and_matrix_parameters(self):
        self.assertEqual(
            sanitize_navigation_url("https://example.com/users/me%40example.com/settings"),
            "https://example.com/users",
        )
        self.assertEqual(
            sanitize_navigation_url("https://example.com/settings;token=SECRET/security"),
            "https://example.com",
        )

    def test_truncates_email_path_segment(self):
        self.assertEqual(
            sanitize_navigation_url("https://example.com/users/me@example.com/settings"),
            "https://example.com/users",
        )

    def test_truncates_long_token_like_segment(self):
        token = "A1" * 30
        self.assertEqual(
            sanitize_navigation_url(f"https://example.com/s/{token}"),
            "https://example.com",
        )

    def test_keeps_normal_account_page(self):
        self.assertEqual(
            sanitize_navigation_url("https://example.com/account/security"),
            "https://example.com/account/security",
        )
        self.assertEqual(sanitize_navigation_url("https://example.com"), "https://example.com")

    def test_rejects_unsafe_schemes(self):
        self.assertEqual(sanitize_navigation_url("javascript:alert(1)"), "")
        self.assertEqual(sanitize_navigation_url("/relative"), "")
        self.assertEqual(sanitize_navigation_url(""), "")

    def test_action_urls_are_sanitized(self):
        cleaned = sanitize_actions(
            [
                {
                    "action": "navigate",
                    "url": "https://example.com/verify?token=secret",
                }
            ]
        )
        self.assertEqual(cleaned[0]["url"], "https://example.com")


class TestRecipeHelpers(unittest.TestCase):
    def test_normalize_site(self):
        self.assertEqual(normalize_site("WWW.Example.com."), "example.com")
        self.assertEqual(normalize_site("example.com"), "example.com")
        self.assertEqual(normalize_site(""), "")

    def test_same_origin(self):
        self.assertTrue(same_origin("https://example.com/a", "https://example.com/b"))
        self.assertFalse(same_origin("https://example.com/a", "http://example.com/b"))
        self.assertFalse(same_origin("https://other.com/a", "https://example.com/b"))
        self.assertFalse(same_origin("/relative", "https://example.com"))

    def test_sanitize_drops_values_and_password_text(self):
        cleaned = sanitize_actions(
            [
                {
                    "action": "change",
                    "tag": "input",
                    "type": "password",
                    "text": "hunter2",
                    "value": "hunter2",
                    "name": "new_password",
                },
                {
                    "action": "click",
                    "tag": "button",
                    "text": "Save",
                    "value": "ignored",
                    "at": 123,
                },
            ]
        )
        self.assertEqual(len(cleaned), 2)
        self.assertNotIn("value", cleaned[0])
        self.assertNotIn("text", cleaned[0])
        self.assertEqual(cleaned[1]["text"], "Save")
        self.assertNotIn("value", cleaned[1])
        self.assertNotIn("at", cleaned[1])

    def test_sanitize_collapses_duplicates_and_caps_length(self):
        repeated = [{"action": "click", "text": "Next"}] * 100
        cleaned = sanitize_actions(repeated)
        self.assertEqual(len(cleaned), 1)
        many = [{"action": "click", "text": f"Step {index}"} for index in range(100)]
        self.assertEqual(len(sanitize_actions(many)), 40)


class TestRecipeStore(unittest.TestCase):
    def test_missing_file_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = RecipeStore(Path(tmp) / "nested" / "sites.json")
            self.assertIsNone(store.get("example.com"))
            self.assertEqual(store.summary("example.com"), "")

    def test_record_roundtrip_and_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            store = RecipeStore(path)
            store.record(
                "www.example.com",
                reason="captcha challenge required",
                resolved_url="https://example.com/settings/security",
                actions=[{"action": "click", "tag": "button", "text": "Security"}],
            )
            store.record(
                "example.com",
                reason="sms challenge required",
                resolved_url="https://example.com/security",
            )
            reloaded = RecipeStore(path)
            entry = reloaded.get("example.com")
            self.assertIsNotNone(entry)
            self.assertEqual(entry["count"], 2)
            self.assertEqual(entry["reason"], "sms challenge required")
            self.assertIn("https://example.com/security", reloaded.summary("example.com"))
            # The second attempt had no recorded clicks; the first set is kept.
            self.assertEqual(entry["actions"][0]["text"], "Security")

    def test_file_is_valid_json_with_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            RecipeStore(path).record("example.com", reason="x")
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], 1)
            self.assertIn("example.com", data["sites"])

    def test_malformed_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text("not json", encoding="utf-8")
            with self.assertRaises(RecipeError):
                RecipeStore(path)

    def test_load_sanitizes_legacy_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "sites": {
                            "example.com": {
                                "resolved_url": "https://example.com/reset?token=secret",
                                "actions": [
                                    {
                                        "action": "navigate",
                                        "url": "https://example.com/verify?code=123456",
                                    }
                                ],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            entry = RecipeStore(path).get("example.com")
            self.assertEqual(entry["resolved_url"], "https://example.com")
            self.assertEqual(entry["actions"][0]["url"], "https://example.com")

    def test_record_never_persists_common_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sites.json"
            token = "abcdef0123456789abcdef0123456789"
            store = RecipeStore(path)
            store.record(
                "example.com",
                reason="blocked",
                resolved_url=f"https://example.com/confirm/{token}",
                actions=[
                    {
                        "action": "navigate",
                        "url": f"https://example.com/set-new-password/{token}",
                    }
                ],
            )
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(token, text)
            entry = store.get("example.com")
            self.assertEqual(entry["resolved_url"], "https://example.com")
            self.assertEqual(entry["actions"][0]["url"], "https://example.com")

    def test_empty_site_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = RecipeStore(Path(tmp) / "sites.json")
            with self.assertRaises(RecipeError):
                store.record("", reason="x")


if __name__ == "__main__":
    unittest.main()
