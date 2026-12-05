from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any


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

