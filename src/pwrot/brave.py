"""Backwards-compatible Brave aliases for :mod:`pwrot.browser_store`.

The sync used to be Brave-only; it now supports every Chromium-family browser
on Windows, macOS and Linux.  This module is kept so old imports such as
``from pwrot.brave import update_logins`` keep working and default to Brave.
"""

from __future__ import annotations

from pathlib import Path

from .browser_store import (
    BROWSER_KEYS,
    BROWSERS,
    Browser,
    FoundProfile,
    LoginUpdate,
    SyncError,
    SyncResult,
    decode_password,
    decode_v10,
    discover_profiles,
    encode_password,
    encode_v10,
    get_browser,
    guess_browser,
    is_browser_running,
    load_master_key,
    login_data_path,
    update_logins,
    updates_from_report,
    updates_from_results,
)
from .browser_store import (
    default_user_data_dir as _default_user_data_dir,
)
from .browser_store import (
    resolve_user_data_dir as _resolve_user_data_dir,
)

BraveSyncError = SyncError


def default_user_data_dir() -> Path | None:
    """Return Brave's user-data folder on this machine, if installed."""
    return _default_user_data_dir("brave")


def resolve_user_data_dir(value: str | Path | None = None) -> Path:
    """Resolve a Brave user-data folder (explicit or auto-detected)."""
    return _resolve_user_data_dir(value, browser="brave")


def is_brave_running() -> bool:
    """Return True when a Brave process is alive."""
    return is_browser_running("brave")


__all__ = [
    "BROWSERS",
    "BROWSER_KEYS",
    "BraveSyncError",
    "Browser",
    "FoundProfile",
    "LoginUpdate",
    "SyncError",
    "SyncResult",
    "decode_password",
    "decode_v10",
    "default_user_data_dir",
    "discover_profiles",
    "encode_password",
    "encode_v10",
    "get_browser",
    "guess_browser",
    "is_brave_running",
    "is_browser_running",
    "load_master_key",
    "login_data_path",
    "resolve_user_data_dir",
    "update_logins",
    "updates_from_report",
    "updates_from_results",
]
