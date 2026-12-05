from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_DEFAULT_SKIP_DOMAINS = [
    "*bank*",
    "*paypal*",
    "*stripe*",
    "*coinbase*",
    "*binance*",
    "*.gov",
    "*aws.amazon.com*",
    "*azure*",
    "*appleid*",
    "*icloud*",
    "*okta*",
    "*workday*",
    "*accounts.google.com*",
]


def default_config_data() -> dict[str, Any]:
    """Built-in settings used when no config.yaml is present."""
    return {
        "csv": {"path": "", "output": None},
        "rotation": {
            "new_password": {"length": 24, "symbols": True},
            "delay_between_sites_seconds": 5,
            "max_sites_per_run": 0,
        },
        "safety": {
            "only_domains": [],
            "skip_domains": list(_DEFAULT_SKIP_DOMAINS),
            "skip_email_account": True,
            "skip_password_manager": True,
        },
        "gmail": {
            "enabled": False,
            "address": "",
            "app_password_env": "GMAIL_APP_PASSWORD",
            "folder": "INBOX",
            "lookback_seconds": 300,
            "confirm_timeout_seconds": 45,
        },
        "llm": {
            "enabled": False,
            "provider": "ollama",
            "base_url": "http://localhost:11434/v1",
            "model": "qwen3.5:4b",
            "api_key_env": "",
            "timeout_seconds": 120,
            "max_calls_per_site": 8,
            "include_page_text": False,
            "allow_remote": False,
        },
        "browser": {
            "headless": False,
            "slow_mo_ms": 50,
            "timeout_ms": 30000,
            "profile_dir": ".browser-profile",
            "channel": "chrome",
        },
        "verification": {
            "relogin": True,
            "headless": True,
            "timeout_seconds": 90,
        },
        "assist": {"enabled": False, "recipes_path": "sites/assist-recipes.json"},
        "websearch": {
            "enabled": True,
            "provider": "auto",
            "max_results": 8,
            "max_pages_to_try": 3,
            "timeout_seconds": 10,
            "navigation_timeout_ms": 25000,
            "allow_external_navigation": False,
        },
        "discovery": {
            "crawl_site": True,
            "max_pages": 4,
            "navigation_timeout_ms": 25000,
        },
        "passwords": {
            "sync": False,
            "browser": "auto",
            "user_data_dir": None,
            "profile": "Default",
        },
        "report": {"path": "output/run.json"},
        "logging": {"audit_path": "output/audit.jsonl"},
    }


@dataclass
class Config:
    """Thin wrapper around config.yaml with dotted lookups and path helpers."""

    path: Path
    data: dict[str, Any]

    @classmethod
    def load(cls, path: str | Path) -> Config:
        path = Path(path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(
                f"Config not found: {path}\n"
                "Create config.yaml in the project directory and add your settings."
            )
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover - dependency error
            raise RuntimeError("PyYAML is required: pip install pyyaml") from exc
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        if not isinstance(data, dict):
            raise ValueError("config.yaml must contain a mapping at the top level")
        return cls(path=path, data=data)

    @classmethod
    def defaults(cls, path: str | Path) -> Config:
        """Return built-in settings anchored to the given directory."""
        return cls(path=Path(path).expanduser().resolve(), data=default_config_data())

    @property
    def base_dir(self) -> Path:
        return self.path.parent

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def section(self, name: str) -> dict[str, Any]:
        value = self.data.get(name) or {}
        if not isinstance(value, dict):
            raise ValueError(f"config section '{name}' must be a mapping")
        return value

    def resolve(self, value: str | Path) -> Path:
        """Resolve a config path relative to the config file's directory."""
        path = Path(os.path.expandvars(str(value))).expanduser()
        if not path.is_absolute():
            path = self.base_dir / path
        return path.resolve()


def load_env_file(path: Path) -> None:
    """Load KEY=VALUE pairs from a .env file without overriding real env vars."""
    try:
        if not path.is_file():
            return
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError:
        return

