from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.llm import LLMClient, LLMError  # noqa: E402


def element(
    element_id: int,
    *,
    tag: str = "input",
    type: str = "text",
    name: str = "",
    autocomplete: str = "",
    placeholder: str = "",
    text: str = "",
    input_id: str = "",
    aria: str = "",
    title: str = "",
) -> dict:
    return {
        "id": element_id,
        "tag": tag,
        "type": type,
        "name": name,
        "input_id": input_id,
        "autocomplete": autocomplete,
        "placeholder": placeholder,
        "aria": aria,
        "title": title,
        "text": text,
        "href": "",
        "maxlength": 0,
        "disabled": False,
    }


def snapshot(elements, text: str = "") -> dict:
    return {"url": "https://example.com", "title": "", "text": text, "elements": elements}


class TestPromptRedaction(unittest.TestCase):
    def _capture(self, client: LLMClient, snap: dict) -> str:
        captured = {}

        def fake_chat(system, user, temperature=0):
            captured["system"] = system
            captured["user"] = user
            return '{"id": 2}'

        with patch.object(client, "chat", fake_chat):
            self.assertEqual(client.pick_element(snap, "continue"), 2)
        return captured["user"]

    def test_form_values_are_never_sent(self):
        client = LLMClient(base_url="http://localhost:11434/v1", model="test")
        snap = snapshot(
            [
                element(0, name="otp", autocomplete="one-time-code", text="123456"),
                element(1, name="username", text="me@example.com"),
                element(2, tag="button", text="Continue"),
            ],
            text="Your code is 654321 for me@example.com",
        )
        prompt = self._capture(client, snap)
        self.assertNotIn("123456", prompt)
        self.assertNotIn("654321", prompt)
        self.assertNotIn("me@example.com", prompt)
        self.assertIn("Continue", prompt)

    def test_sensitive_fields_are_marked_redacted(self):
        client = LLMClient(base_url="http://localhost:11434/v1", model="test")
        snap = snapshot(
            [
                element(0, name="otp_code", placeholder="6-digit code"),
                element(1, tag="button", text="Verify"),
            ]
        )
        prompt = self._capture(client, snap)
        self.assertIn("[redacted]", prompt)
        self.assertNotIn("6-digit code", prompt)

    def test_page_text_is_opt_in_and_redacted(self):
        client = LLMClient(base_url="http://localhost:11434/v1", model="test")
        snap = snapshot(
            [element(0, tag="button", text="Continue")],
            text="me@example.com 654321 card 4111 1111 1111 1111 ssn 123-45-6789",
        )
        prompt = self._capture(client, snap)
        self.assertNotIn("me@example.com", prompt)
        self.assertNotIn("654321", prompt)
        self.assertNotIn("4111 1111 1111 1111", prompt)
        self.assertNotIn("123-45-6789", prompt)

        enabled = LLMClient(
            base_url="http://localhost:11434/v1",
            model="test",
            include_page_text=True,
        )
        enabled_prompt = self._capture(enabled, snap)
        self.assertIn("[email]", enabled_prompt)
        self.assertIn("[number]", enabled_prompt)
        self.assertNotIn("654321", enabled_prompt)
        self.assertNotIn("4111 1111 1111 1111", enabled_prompt)
        self.assertNotIn("123-45-6789", enabled_prompt)

    def test_non_form_text_is_sanitized(self):
        client = LLMClient(base_url="http://localhost:11434/v1", model="test")
        snap = snapshot(
            [
                element(0, tag="a", text="me@example.com"),
                element(1, tag="button", text="Card 4111 1111 1111 1111"),
                element(2, tag="button", text="Your code is 123456"),
                element(3, tag="button", text="UUID 550e8400-e29b-41d4-a716-446655440000"),
            ]
        )
        prompt = self._capture(client, snap)
        self.assertNotIn("me@example.com", prompt)
        self.assertNotIn("4111 1111 1111 1111", prompt)
        self.assertNotIn("123456", prompt)
        self.assertNotIn("550e8400-e29b-41d4-a716-446655440000", prompt)
        self.assertIn("[email]", prompt)
        self.assertIn("[number]", prompt)
        self.assertIn("[uuid]", prompt)


class TestRemoteGuard(unittest.TestCase):
    def test_loopback_is_allowed(self):
        LLMClient(base_url="http://localhost:11434/v1", model="test").ensure_allowed()
        LLMClient(base_url="http://127.0.0.1:11434/v1", model="test").ensure_allowed()

    def test_remote_is_refused_by_default(self):
        for base_url in (
            "https://api.example.com/v1",
            "http://127.0.0.1.evil.example/v1",
            "http://127.0.0.1.nip.io/v1",
            "http://0.0.0.0:11434/v1",
            "http://localhost.evil.example/v1",
        ):
            with self.subTest(base_url=base_url):
                client = LLMClient(base_url=base_url, model="test")
                with self.assertRaises(LLMError):
                    client.ensure_allowed()

    def test_remote_can_be_explicitly_allowed(self):
        client = LLMClient(
            base_url="https://api.example.com/v1",
            model="test",
            allow_remote=True,
        )
        client.ensure_allowed()

    def test_loopback_hostname_with_trailing_dot_is_allowed(self):
        LLMClient(base_url="http://localhost.:11434/v1", model="test").ensure_allowed()


if __name__ == "__main__":
    unittest.main()
