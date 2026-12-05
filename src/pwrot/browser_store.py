"""Cross-platform sync for Chromium password stores.

Every Chromium-family browser (Chrome, Edge, Brave, Chromium, Vivaldi, Opera)
stores saved logins in the same SQLite schema (``Login Data``).  Only the
encryption of the ``password_value`` column differs by operating system:

========  ==========  ====================================================
OS        Cipher      Key source
========  ==========  ====================================================
Windows   AES-256-GCM  ``os_crypt.encrypted_key`` in ``Local State``,
                      unwrapped with DPAPI.
macOS     AES-128-CBC  "Safe Storage" password from the login Keychain,
                      PBKDF2-SHA1(1003 iterations, salt ``saltysalt``).
Linux     AES-128-CBC  Secret Service (``secret-tool``) or the fallback
                      ``peanuts`` password, PBKDF2-SHA1(1 iteration).
========  ==========  ====================================================

The module never talks to the browser UI.  It edits the encrypted store
directly, which only works while the browser is closed.
"""

from __future__ import annotations

import base64
import csv
import ctypes
import ctypes.wintypes
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from .security import restrict_file

_CHROMIUM_EPOCH_OFFSET = 11644473600
_CREATE_NO_WINDOW = 0x08000000

# Chromium's legacy AES-CBC parameters (macOS + Linux).
_PBKDF2_SALT = b"saltysalt"
_MAC_ITERATIONS = 1003
_LINUX_ITERATIONS = 1
_CBC_IV = b" " * 16

# Environment override, mainly for CI, Docker or keychains that cannot be read
# non-interactively.
_SAFE_STORAGE_ENV = "PWROT_SAFE_STORAGE_PASSWORD"


class SyncError(RuntimeError):
    """Raised when a browser password store cannot be read or updated."""


@dataclass
class LoginUpdate:
    """One password that should be written into a browser's password store."""

    site: str
    url: str
    username: str
    new_password: str

    @property
    def host(self) -> str:
        return _host(self.url)


@dataclass
class SyncResult:
    site: str
    url: str
    username: str
    status: str  # updated | not found | ambiguous | error
    reason: str = ""
    matched: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "updated"


@dataclass(frozen=True)
class Browser:
    """Static description of a supported Chromium browser."""

    key: str
    label: str
    process_names: tuple[str, ...]
    user_data: dict[str, tuple[str, ...]]
    keychain_services: tuple[str, ...] = ()
    secret_applications: tuple[str, ...] = ()


@dataclass(frozen=True)
class FoundProfile:
    browser: Browser
    user_data_dir: Path
    profiles: tuple[str, ...]


# User-data folders per platform.  ``~`` and environment variables are
# expanded at lookup time, so nothing here is tied to one machine.
BROWSERS: tuple[Browser, ...] = (
    Browser(
        key="chrome",
        label="Google Chrome",
        process_names=("chrome", "chrome.exe", "google chrome"),
        user_data={
            "windows": ("%LOCALAPPDATA%/Google/Chrome/User Data",),
            "macos": ("~/Library/Application Support/Google/Chrome",),
            "linux": (
                "~/.config/google-chrome",
                "~/.var/app/com.google.Chrome/config/google-chrome",
            ),
        },
        keychain_services=("Chrome Safe Storage",),
        secret_applications=("chrome",),
    ),
    Browser(
        key="edge",
        label="Microsoft Edge",
        process_names=("msedge", "msedge.exe", "microsoft edge"),
        user_data={
            "windows": ("%LOCALAPPDATA%/Microsoft/Edge/User Data",),
            "macos": ("~/Library/Application Support/Microsoft Edge",),
            "linux": (
                "~/.config/microsoft-edge",
                "~/.var/app/com.microsoft.Edge/config/microsoft-edge",
            ),
        },
        keychain_services=("Microsoft Edge Safe Storage",),
        secret_applications=("microsoft-edge",),
    ),
    Browser(
        key="brave",
        label="Brave",
        process_names=("brave", "brave.exe", "brave browser"),
        user_data={
            "windows": ("%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data",),
            "macos": ("~/Library/Application Support/BraveSoftware/Brave-Browser",),
            "linux": (
                "~/.config/BraveSoftware/Brave-Browser",
                "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
            ),
        },
        keychain_services=("Brave Safe Storage",),
        secret_applications=("brave",),
    ),
    Browser(
        key="chromium",
        label="Chromium",
        process_names=("chromium", "chromium.exe", "chromium browser"),
        user_data={
            "windows": ("%LOCALAPPDATA%/Chromium/User Data",),
            "macos": ("~/Library/Application Support/Chromium",),
            "linux": (
                "~/.config/chromium",
                "~/snap/chromium/common/chromium",
                "~/.var/app/org.chromium.Chromium/config/chromium",
            ),
        },
        keychain_services=("Chromium Safe Storage",),
        secret_applications=("chromium",),
    ),
    Browser(
        key="vivaldi",
        label="Vivaldi",
        process_names=("vivaldi", "vivaldi.exe"),
        user_data={
            "windows": ("%LOCALAPPDATA%/Vivaldi/User Data",),
            "macos": ("~/Library/Application Support/Vivaldi",),
            "linux": (
                "~/.config/vivaldi",
                "~/.var/app/com.vivaldi.Vivaldi/config/vivaldi",
            ),
        },
        keychain_services=("Vivaldi Safe Storage",),
        secret_applications=("vivaldi",),
    ),
    Browser(
        key="opera",
        label="Opera",
        process_names=("opera", "opera.exe"),
        user_data={
            "windows": ("%APPDATA%/Opera Software/Opera Stable",),
            "macos": ("~/Library/Application Support/com.operasoftware.Opera",),
            "linux": ("~/.config/opera",),
        },
        keychain_services=("Opera Safe Storage",),
        secret_applications=("opera",),
    ),
)

BROWSER_KEYS = tuple(browser.key for browser in BROWSERS)


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


# ---------------------------------------------------------------------------
# Platform helpers
# ---------------------------------------------------------------------------


def _platform() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _host(url: str) -> str:
    value = (url or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "https://" + value
    try:
        return (urlparse(value).hostname or "").lower().removeprefix("www.").rstrip(".")
    except ValueError:
        return ""


def _now_chromium() -> int:
    return int((time.time() + _CHROMIUM_EPOCH_OFFSET) * 1_000_000)


def _expand(template: str) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(template))
    return Path(expanded)


def get_browser(key: str | Browser | None) -> Browser | None:
    """Resolve a browser key to its definition. ``None``/``auto`` means any."""
    if isinstance(key, Browser):
        return key
    if not key:
        return None
    normalized = str(key).strip().lower()
    if normalized in {"", "auto", "any", "default"}:
        return None
    for browser in BROWSERS:
        if browser.key == normalized:
            return browser
    choices = ", ".join(BROWSER_KEYS)
    raise SyncError(f"Unknown browser {key!r}. Choose one of: {choices}, or auto.")


def _profile_names(user_data_dir: Path) -> tuple[str, ...]:
    try:
        children = list(user_data_dir.iterdir())
    except OSError:
        return ()
    children.sort(key=lambda path: (path.name != "Default", path.name.lower()))
    return tuple(
        child.name
        for child in children
        if child.is_dir() and (child / "Login Data").is_file()
    )


def discover_profiles(
    browser: str | Browser | None = None, platform: str | None = None
) -> list[FoundProfile]:
    """Return installed Chromium password stores for this platform."""
    plat = platform or _platform()
    wanted = get_browser(browser)
    found: list[FoundProfile] = []
    seen: set[Path] = set()
    for spec in BROWSERS:
        if wanted is not None and spec.key != wanted.key:
            continue
        for template in spec.user_data.get(plat, ()):
            path = _expand(template)
            if not path.is_dir():
                continue
            profiles = _profile_names(path)
            if not profiles:
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            found.append(FoundProfile(spec, resolved, profiles))
    return found


def default_user_data_dir(browser: str | Browser | None = None) -> Path | None:
    found = discover_profiles(browser)
    return found[0].user_data_dir if found else None


def guess_browser(user_data_dir: str | Path) -> str | None:
    """Best-effort browser identification from a user-data folder path."""
    target = Path(user_data_dir).expanduser().resolve()
    lowered = str(target).lower()
    for spec in BROWSERS:
        for templates in spec.user_data.values():
            for template in templates:
                if _expand(template).resolve() == target:
                    return spec.key
    tokens = {
        "chrome": ("google/chrome", "google-chrome"),
        "edge": ("microsoft/edge", "microsoft-edge", "microsoft edge"),
        "brave": ("bravesoftware", "brave-browser", "brave browser"),
        "chromium": ("chromium",),
        "vivaldi": ("vivaldi",),
        "opera": ("opera",),
    }
    for key, needles in tokens.items():
        if any(needle in lowered for needle in needles):
            return key
    return None


def resolve_user_data_dir(
    value: str | Path | None = None, browser: str | Browser | None = None
) -> Path:
    """Resolve an explicit folder or auto-detect the first installed browser."""
    if value:
        path = Path(os.path.expandvars(str(value))).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        return path.resolve()
    found = default_user_data_dir(browser)
    if found is not None:
        return found
    tried: list[str] = []
    plat = _platform()
    for spec in BROWSERS:
        for template in spec.user_data.get(plat, ()):
            tried.append(str(_expand(template)))
    hint = "\n  ".join(tried)
    raise SyncError(
        "Could not find a Chromium password store.\n"
        f"Looked for:\n  {hint}\n"
        "Pass --user-data-dir PATH, or set passwords.user_data_dir in config.yaml."
    )


def login_data_path(user_data_dir: str | Path, profile: str = "Default") -> Path:
    return Path(user_data_dir) / profile / "Login Data"


# ---------------------------------------------------------------------------
# Detecting a running browser
# ---------------------------------------------------------------------------


def _process_names() -> list[str]:
    plat = _platform()
    try:
        if plat == "windows":
            completed = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=20,
                creationflags=_CREATE_NO_WINDOW,
            )
            names: list[str] = []
            for line in (completed.stdout or "").splitlines():
                if not line.strip():
                    continue
                row = next(csv.reader([line]), [])
                if row:
                    names.append(row[0])
            return names
        completed = subprocess.run(
            ["ps", "-A", "-o", "comm="],
            capture_output=True,
            text=True,
            timeout=20,
        )
        return [
            Path(line.strip()).name
            for line in (completed.stdout or "").splitlines()
            if line.strip()
        ]
    except (OSError, subprocess.SubprocessError):
        return []


def _normalize_process(name: str) -> str:
    base = Path(name).name.lower()
    return base[:-4] if base.endswith(".exe") else base


def is_browser_running(browser: str | Browser | None = None) -> bool:
    """Return True when a matching browser process is alive.

    ``browser=None`` checks every supported browser, which is the safe default
    when the target cannot be identified.

    Matching is exact, not substring-based: Brave leaves ``BraveCrashHandler``
    helpers running after the browser closes, and they do not lock ``Login
    Data``.  macOS reports the main process as "Brave Browser" / "Google
    Chrome", hence the space-separated aliases.
    """
    spec = get_browser(browser)
    specs = [spec] if spec is not None else list(BROWSERS)
    tokens = {
        _normalize_process(name) for item in specs for name in item.process_names
    }
    return any(_normalize_process(command) in tokens for command in _process_names())


# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------


def _dpapi_unprotect(data: bytes) -> bytes:
    if os.name != "nt":
        raise SyncError("DPAPI is only available on Windows.")
    buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DataBlob()
    if not ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise SyncError(
            f"Windows could not unlock the browser's encryption key: {ctypes.WinError()}"
        )
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _derived_key(password: str | bytes, iterations: int) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    secret = password.encode("utf-8") if isinstance(password, str) else password
    return PBKDF2HMAC(
        algorithm=hashes.SHA1(),
        length=16,
        salt=_PBKDF2_SALT,
        iterations=iterations,
    ).derive(secret)


def _windows_master_key(user_data_dir: Path) -> bytes:
    data = _read_local_state(user_data_dir)
    os_crypt = data.get("os_crypt") or {}
    encrypted = os_crypt.get("encrypted_key")
    if not encrypted:
        if os_crypt.get("app_bound_encrypted_key"):
            raise SyncError(
                "This browser only has an app-bound (v20) key. App-bound "
                "encryption can only be produced/consumed by the browser "
                "itself; the sync cannot create v20 entries."
            )
        raise SyncError("Local State has no os_crypt.encrypted_key")
    try:
        raw = base64.b64decode(encrypted)
    except ValueError as exc:
        raise SyncError("The browser's encryption key is not valid base64") from exc
    if raw.startswith(b"DPAPI"):
        raw = raw[5:]
    return _dpapi_unprotect(raw)


def _macos_safe_storage_password(spec: Browser | None) -> str:
    override = os.environ.get(_SAFE_STORAGE_ENV)
    if override:
        return override
    services: list[str] = []
    if spec is not None:
        services.extend(spec.keychain_services)
    for browser in BROWSERS:
        services.extend(browser.keychain_services)
    for service in dict.fromkeys(services):
        try:
            completed = subprocess.run(
                ["security", "find-generic-password", "-w", "-s", service],
                capture_output=True,
                text=True,
                timeout=20,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if completed.returncode == 0 and completed.stdout.strip():
            return completed.stdout.strip()
    raise SyncError(
        "Could not read a Safe Storage password from the macOS Keychain. "
        f"Set {_SAFE_STORAGE_ENV} to the browser's Safe Storage password."
    )


def _linux_safe_storage_password(spec: Browser | None) -> str:
    override = os.environ.get(_SAFE_STORAGE_ENV)
    if override:
        return override
    applications: list[str] = []
    if spec is not None:
        applications.extend(spec.secret_applications)
    for browser in BROWSERS:
        applications.extend(browser.secret_applications)
    for application in dict.fromkeys(applications):
        for attributes in (
            ("application", application),
            ("application", application, "xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
        ):
            try:
                completed = subprocess.run(
                    ["secret-tool", "lookup", *attributes],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except (OSError, subprocess.SubprocessError):
                break
            if completed.returncode == 0 and completed.stdout.strip():
                return completed.stdout.strip()
    # Chromium's documented no-keyring fallback.
    return "peanuts"


def _read_local_state(user_data_dir: Path) -> dict:
    local_state = Path(user_data_dir) / "Local State"
    try:
        return json.loads(local_state.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SyncError(f"Cannot read {local_state}: {exc}") from exc


def load_master_key(
    user_data_dir: str | Path, browser: str | Browser | None = None
) -> bytes:
    """Return the symmetric key needed to read/write this store's passwords."""
    user_data_dir = Path(user_data_dir)
    spec = get_browser(browser)
    platform = _platform()
    if platform == "windows":
        return _windows_master_key(user_data_dir)
    if platform == "macos":
        password = _macos_safe_storage_password(spec)
        return _derived_key(password, _MAC_ITERATIONS)
    password = _linux_safe_storage_password(spec)
    return _derived_key(password, _LINUX_ITERATIONS)


# ---------------------------------------------------------------------------
# Encryption formats
# ---------------------------------------------------------------------------


def encode_v10(master_key: bytes, password: str) -> bytes:
    """Encrypt a password as Windows ``v10`` (AES-256-GCM + 12-byte nonce)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    ciphertext = AESGCM(master_key).encrypt(nonce, password.encode("utf-8"), None)
    return b"v10" + nonce + ciphertext


def decode_v10(master_key: bytes, blob: bytes) -> str:
    """Decrypt a Windows ``v10`` password entry (used to verify a write)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if not blob or not blob.startswith(b"v10") or len(blob) < 15:
        raise SyncError("Stored password is not a v10 GCM entry")
    try:
        return AESGCM(master_key).decrypt(blob[3:15], blob[15:], None).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - cryptography raises several types
        raise SyncError(f"Could not verify the written password: {exc}") from exc


def _encode_cbc(master_key: bytes, password: str) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    padder = padding.PKCS7(128).padder()
    padded = padder.update(password.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(master_key), modes.CBC(_CBC_IV)).encryptor()
    return b"v10" + encryptor.update(padded) + encryptor.finalize()


def _decode_cbc(master_key: bytes, blob: bytes) -> str:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if not blob or not blob.startswith(b"v10"):
        raise SyncError("Stored password is not a v10 CBC entry")
    ciphertext = blob[3:]
    if not ciphertext or len(ciphertext) % 16:
        raise SyncError("Stored password has an invalid CBC length")
    try:
        decryptor = Cipher(algorithms.AES(master_key), modes.CBC(_CBC_IV)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - cryptography raises several types
        raise SyncError(f"Could not verify the written password: {exc}") from exc


def encode_password(
    master_key: bytes, password: str, platform: str | None = None
) -> bytes:
    """Encrypt a password in the format the current platform's Chromium reads."""
    if (platform or _platform()) == "windows":
        return encode_v10(master_key, password)
    return _encode_cbc(master_key, password)


def decode_password(master_key: bytes, blob: bytes, platform: str | None = None) -> str:
    """Decrypt a password written by :func:`encode_password`."""
    if (platform or _platform()) == "windows":
        return decode_v10(master_key, blob)
    return _decode_cbc(master_key, blob)


# ---------------------------------------------------------------------------
# Database update
# ---------------------------------------------------------------------------


def _backup_database(db_path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = db_path.with_name(f"{db_path.name}.pwrot-backup-{stamp}")
    shutil.copy2(db_path, backup)
    restrict_file(backup)
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = db_path.with_name(db_path.name + suffix)
        if sidecar.exists():
            sidecar_backup = backup.with_name(backup.name + suffix)
            shutil.copy2(sidecar, sidecar_backup)
            restrict_file(sidecar_backup)
    return backup


def _matching_rows(
    connection: sqlite3.Connection, update: LoginUpdate
) -> list[tuple[int, str, str, str]]:
    host = update.host
    if not host:
        return []
    rows = connection.execute(
        "SELECT id, origin_url, username_value, signon_realm FROM logins "
        "WHERE lower(username_value) = lower(?)",
        (update.username,),
    ).fetchall()
    matched = []
    for row_id, origin, username, realm in rows:
        origin_host = _host(origin)
        realm_host = _host(realm)
        if origin_host == host or realm_host == host:
            matched.append((row_id, origin, username, realm))
    return matched


def update_logins(
    user_data_dir: str | Path,
    updates: list[LoginUpdate],
    profile: str = "Default",
    dry_run: bool = False,
    browser: str | Browser | None = None,
) -> list[SyncResult]:
    """Write new passwords into a Chromium password store.

    The browser must be closed: Chromium keeps the database locked and caches
    entries in memory, so a running browser would overwrite the change.
    """
    results: list[SyncResult] = []
    db_path = login_data_path(user_data_dir, profile)
    spec = get_browser(browser) or get_browser(guess_browser(user_data_dir))
    label = spec.label if spec is not None else "The browser"
    if not db_path.is_file():
        raise SyncError(f"Password database not found: {db_path}")
    if is_browser_running(spec.key if spec is not None else None) and not dry_run:
        raise SyncError(
            f"{label} is still running. Close every {label} window (including "
            "background processes) and run the sync again."
        )

    platform = _platform()
    master_key = None if dry_run else load_master_key(user_data_dir, browser=spec)
    backup: Path | None = _backup_database(db_path) if (updates and not dry_run) else None
    connection: sqlite3.Connection | None = None
    try:
        if dry_run:
            connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=15)
        else:
            connection = sqlite3.connect(str(db_path), timeout=15)
        connection.execute("PRAGMA busy_timeout = 15000")
        for update in updates:
            try:
                rows = _matching_rows(connection, update)
            except sqlite3.Error as exc:
                results.append(
                    SyncResult(update.site, update.url, update.username, "error", str(exc))
                )
                continue
            if not rows:
                results.append(
                    SyncResult(
                        update.site,
                        update.url,
                        update.username,
                        "not found",
                        "no saved login for this site and username",
                    )
                )
                continue
            if dry_run:
                results.append(
                    SyncResult(
                        update.site,
                        update.url,
                        update.username,
                        "updated",
                        "dry run",
                        [row[1] for row in rows],
                    )
                )
                continue
            blob = encode_password(master_key, update.new_password, platform)
            now = _now_chromium()
            try:
                connection.execute("BEGIN IMMEDIATE")
                for row_id, _origin, _username, _realm in rows:
                    connection.execute(
                        "UPDATE logins SET password_value = ?, "
                        "date_password_modified = ?, date_last_used = 0 "
                        "WHERE id = ?",
                        (blob, now, row_id),
                    )
                for row_id, origin, _username, _realm in rows:
                    stored = connection.execute(
                        "SELECT password_value FROM logins WHERE id = ?", (row_id,)
                    ).fetchone()
                    if (
                        not stored
                        or decode_password(master_key, stored[0], platform)
                        != update.new_password
                    ):
                        raise SyncError(f"verification failed for {origin}")
                connection.commit()
            except (sqlite3.Error, SyncError) as exc:
                connection.rollback()
                results.append(
                    SyncResult(update.site, update.url, update.username, "error", str(exc))
                )
                continue
            results.append(
                SyncResult(
                    update.site,
                    update.url,
                    update.username,
                    "updated",
                    "",
                    [row[1] for row in rows],
                )
            )
    finally:
        if connection is not None:
            connection.close()

    for result in results:
        if result.ok and result.reason == "dry run":
            result.reason = "dry run (no changes written)"
        elif result.ok and backup is not None:
            result.reason = f"backup: {backup}"
    return results


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------


def updates_from_report(path: str | Path) -> list[LoginUpdate]:
    """Read rotated rows from a pwrot JSON report."""
    report_path = Path(path)
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SyncError(f"Cannot read report {report_path}: {exc}") from exc
    updates: list[LoginUpdate] = []
    masked = 0
    for row in payload.get("results") or []:
        if row.get("status") != "updated":
            continue
        password = row.get("new_password") or ""
        if not password:
            masked += 1
            continue
        updates.append(
            LoginUpdate(
                site=row.get("site") or _host(row.get("url") or ""),
                url=row.get("url") or "",
                username=row.get("username") or "",
                new_password=password,
            )
        )
    if masked:
        raise SyncError(
            "The report has no plaintext passwords (reports are masked by "
            "default). Regenerate it with --include-passwords, or use --csv "
            "with the rotated file instead."
        )
    return updates


def updates_from_results(results) -> list[LoginUpdate]:
    """Build sync updates from in-memory AccountResult objects."""
    updates: list[LoginUpdate] = []
    for result in results:
        status = getattr(result, "status", None)
        if getattr(status, "value", status) != "updated":
            continue
        if not result.new_password:
            continue
        updates.append(
            LoginUpdate(
                site=result.site or _host(result.url),
                url=result.url,
                username=result.username,
                new_password=result.new_password,
            )
        )
    return updates
