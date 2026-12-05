from __future__ import annotations

import hashlib
import os
import secrets
import string
from pathlib import Path

# Characters that are easy to confuse in a password manager UI.
_AMBIGUOUS = set("Il1O0o`'\"|")
_SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?"


def generate_password(length: int = 24, symbols: bool = True) -> str:
    """Generate a high-entropy password containing every enabled class."""
    pools = [
        "".join(c for c in string.ascii_lowercase if c not in _AMBIGUOUS),
        "".join(c for c in string.ascii_uppercase if c not in _AMBIGUOUS),
        "".join(c for c in string.digits if c not in _AMBIGUOUS),
    ]
    if symbols:
        pools.append("".join(c for c in _SYMBOLS if c not in _AMBIGUOUS))
    if length < len(pools):
        raise ValueError(f"password length must be >= {len(pools)}")
    alphabet = "".join(pools)
    for _ in range(200):
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in pool for c in candidate) for pool in pools):
            return candidate
    # Practically unreachable, but keep the contract.
    return "".join(secrets.choice(alphabet) for _ in range(length))


def hash_secret(value: str) -> str:
    """Stable fingerprint used to detect external vault edits (not reversible)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask(value: str) -> str:
    """Mask a secret for display/logging while keeping a hint of its shape."""
    if not value:
        return ""
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


def redact(text: str, secrets_: list[str] | tuple[str, ...] | None = None) -> str:
    """Remove known secrets from a free-form string before it is persisted."""
    if not text:
        return text
    for secret in sorted((s for s in (secrets_ or []) if s and len(s) >= 4), key=len, reverse=True):
        text = text.replace(secret, "***")
    return text


def restrict_file(path: str | Path, mode: int = 0o600) -> None:
    """Best-effort owner-only permissions for secret-bearing files (POSIX)."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def restrict_dir(path: str | Path, mode: int = 0o700) -> None:
    """Best-effort owner-only permissions for private application directories."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass
