from __future__ import annotations

import ipaddress
import json
import re
import urllib.error
import urllib.request
from urllib.parse import unquote, urlparse


class LLMError(RuntimeError):
    """Raised when the model cannot be reached or returns unusable output."""


_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.I,
)
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{20,}\b")
_DIGIT_GROUP_RE = re.compile(r"(?<!\d)(?:\d[ -]?){3,18}\d(?!\d)")
_SENSITIVE_FIELD_RE = re.compile(
    r"pass|otp|one.?time|code|token|secret|answer|recovery|card|cvv|cvc|ssn|pin|security",
    re.I,
)
_FORM_TAGS = {"input", "textarea", "select"}


def _is_loopback(base_url: str) -> bool:
    host = (urlparse(base_url or "").hostname or "").rstrip(".").lower()
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _sanitize_text(text: str) -> str:
    value = text or ""
    if "%" in value:
        value = unquote(value)
    value = _URL_RE.sub("[url]", value)
    value = _EMAIL_RE.sub("[email]", value)
    value = _UUID_RE.sub("[uuid]", value)
    value = _LONG_TOKEN_RE.sub("[token]", value)
    return _DIGIT_GROUP_RE.sub("[number]", value)


def _redact_element(element: dict) -> dict:
    """Return an LLM-safe copy: no form values and no unsanitized text."""
    raw = dict(element)
    safe = dict(element)
    for key in ("text", "aria", "title", "placeholder", "name", "input_id", "autocomplete"):
        if key in safe:
            safe[key] = _sanitize_text(str(safe[key] or ""))
    if str(safe.get("tag") or "").lower() in _FORM_TAGS:
        safe["text"] = ""
    haystack = " ".join(
        str(raw.get(key) or "")
        for key in ("type", "name", "input_id", "autocomplete", "placeholder", "aria", "title")
    )
    if _SENSITIVE_FIELD_RE.search(haystack):
        safe["text"] = ""
        safe["aria"] = "[redacted]"
        safe["title"] = "[redacted]"
        safe["placeholder"] = "[redacted]"
    return safe


def _extract_json(text: str) -> dict | None:
    text = (text or "").strip()
    if text.startswith("```"):
        lines = [line for line in text.splitlines() if not line.strip().startswith("```")]
        text = "\n".join(lines).strip()
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return None
    try:
        value = json.loads(match.group(0))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class LLMClient:
    """Minimal OpenAI-compatible client. Works with Ollama at /v1."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434/v1",
        model: str = "",
        api_key: str = "",
        timeout: int = 120,
        include_page_text: bool = False,
        allow_remote: bool = False,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.model = model or ""
        self.api_key = api_key or ""
        self.timeout = timeout
        self.include_page_text = bool(include_page_text)
        self.allow_remote = bool(allow_remote)

    @property
    def enabled(self) -> bool:
        return bool(self.base_url and self.model)

    def ensure_allowed(self) -> None:
        if not self.allow_remote and not _is_loopback(self.base_url):
            raise LLMError(
                "refusing a non-loopback LLM endpoint; set llm.allow_remote: true "
                "only after reviewing what page data leaves this machine"
            )

    def chat(self, system: str, user: str, temperature: float = 0) -> str:
        if not self.enabled:
            raise LLMError("LLM is not configured")
        self.ensure_allowed()
        payload = {
            "model": self.model,
            "temperature": temperature,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise LLMError(f"Cannot reach the model at {self.base_url}: {exc}") from exc
        try:
            return body["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError("Model returned an unexpected response") from exc

    def pick_element(self, snapshot: dict, goal: str, extra: str = "") -> int | None:
        """Ask the model which visible element best matches the goal."""
        elements = [_redact_element(element) for element in (snapshot.get("elements") or [])[:80]]
        if not elements:
            return None
        lines = []
        for element in elements:
            lines.append(
                "{id}: <{tag} type={type} name={name!r} id={input_id!r} "
                "autocomplete={autocomplete!r} text={text!r} aria={aria!r} "
                "placeholder={placeholder!r}>".format(**element)
            )
        prompt = (
            f"Goal: {goal}\n"
            f"{extra}\n"
            "Pick exactly one element id from the list. If none fits, use null.\n"
            "Return ONLY JSON: {\"id\": <number or null>}\n\n"
            "Elements:\n" + "\n".join(lines)
        )
        if self.include_page_text:
            page_text = _sanitize_text(str(snapshot.get("text") or ""))[:4000]
            if page_text:
                prompt += "\n\nPage text (redacted):\n" + page_text
        raw = self.chat(
            "You control a browser for a password-reset agent. "
            "Reply with a single JSON object and nothing else.",
            prompt,
        )
        data = _extract_json(raw)
        if not data:
            return None
        value = data.get("id")
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
        return None

    def available_models(self) -> list[str]:
        self.ensure_allowed()
        root = self.base_url
        if root.endswith("/v1"):
            root = root[:-3]
        try:
            with urllib.request.urlopen(root + "/api/tags", timeout=10) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError):
            return []
        return [
            str(item.get("name"))
            for item in (body.get("models") or [])
            if isinstance(item, dict) and item.get("name")
        ]
