from __future__ import annotations

import hashlib
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot import brave as brave_shim  # noqa: E402
from pwrot import browser_store  # noqa: E402

NEW_VALUE = "TestOnly-Value-1!"


class TestBrowserCatalog(unittest.TestCase):
    def test_known_browsers_cover_majors(self):
        self.assertEqual(
            set(browser_store.BROWSER_KEYS),
            {"chrome", "edge", "brave", "chromium", "vivaldi", "opera"},
        )

    def test_every_browser_has_windows_macos_and_linux_paths(self):
        for browser in browser_store.BROWSERS:
            self.assertEqual(
                set(browser.user_data),
                {"windows", "macos", "linux"},
                browser.key,
            )

    def test_get_browser_accepts_key_and_auto(self):
        self.assertEqual(browser_store.get_browser("brave").key, "brave")
        self.assertIsNone(browser_store.get_browser("auto"))
        self.assertIsNone(browser_store.get_browser(None))

    def test_get_browser_rejects_unknown(self):
        with self.assertRaises(browser_store.SyncError):
            browser_store.get_browser("netscape")

    def test_guess_browser_from_path(self):
        self.assertEqual(
            browser_store.guess_browser(
                Path.home() / "Library/Application Support/BraveSoftware/Brave-Browser"
            ),
            "brave",
        )
        self.assertEqual(
            browser_store.guess_browser(Path.home() / ".config/google-chrome"),
            "chrome",
        )
        self.assertEqual(
            browser_store.guess_browser(Path.home() / ".config/microsoft-edge"),
            "edge",
        )


class TestDiscovery(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "User Data"
        (self.root / "Default").mkdir(parents=True)
        (self.root / "Default" / "Login Data").write_bytes(b"db")
        (self.root / "Profile 1").mkdir()
        (self.root / "Profile 1" / "Login Data").write_bytes(b"db")
        (self.root / "Local State").write_text("{}", encoding="utf-8")
        self.spec = browser_store.Browser(
            key="test",
            label="Test Browser",
            process_names=("testbrowser",),
            user_data={"linux": (str(self.root),)},
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_discover_finds_all_profiles_default_first(self):
        with patch.object(browser_store, "BROWSERS", (self.spec,)):
            found = browser_store.discover_profiles(platform="linux")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].browser.key, "test")
        self.assertEqual(found[0].profiles, ("Default", "Profile 1"))
        self.assertEqual(found[0].user_data_dir, self.root.resolve())

    def test_discover_filters_by_browser(self):
        brave_spec = browser_store.Browser(
            key="brave",
            label="Brave",
            process_names=("brave",),
            user_data={"linux": (str(self.root),)},
        )
        chrome_spec = browser_store.Browser(
            key="chrome",
            label="Chrome",
            process_names=("chrome",),
            user_data={"linux": (str(Path(self._tmp.name) / "missing"),)},
        )
        with patch.object(browser_store, "BROWSERS", (brave_spec, chrome_spec)):
            found = browser_store.discover_profiles("brave", platform="linux")
            self.assertEqual(len(found), 1)
            self.assertEqual(
                browser_store.discover_profiles("chrome", platform="linux"), []
            )

    def test_resolve_prefers_explicit_path(self):
        explicit = Path(self._tmp.name) / "explicit"
        self.assertEqual(
            browser_store.resolve_user_data_dir(explicit, browser="chrome"),
            explicit.resolve(),
        )

    def test_resolve_lists_tried_paths_when_missing(self):
        missing = browser_store.Browser(
            key="missing",
            label="Missing Browser",
            process_names=(),
            user_data={"linux": (str(Path(self._tmp.name) / "nowhere"),)},
        )
        with (
            patch.object(browser_store, "BROWSERS", (missing,)),
            patch.object(browser_store, "_platform", return_value="linux"),
        ):
            with self.assertRaises(browser_store.SyncError) as caught:
                browser_store.resolve_user_data_dir()
        self.assertIn("Could not find", str(caught.exception))
        self.assertIn("nowhere", str(caught.exception))


class TestKeyDerivation(unittest.TestCase):
    def test_pbkdf2_matches_hashlib(self):
        expected = hashlib.pbkdf2_hmac("sha1", b"peanuts", b"saltysalt", 1, 16)
        self.assertEqual(browser_store._derived_key("peanuts", 1), expected)

    def test_macos_uses_1003_iterations(self):
        expected = hashlib.pbkdf2_hmac("sha1", b"pw", b"saltysalt", 1003, 16)
        self.assertEqual(browser_store._derived_key("pw", 1003), expected)

    def test_safe_storage_env_override(self):
        with patch.dict(
            "os.environ", {"PWROT_SAFE_STORAGE_PASSWORD": "from-env"}, clear=False
        ):
            self.assertEqual(
                browser_store._macos_safe_storage_password(None), "from-env"
            )
            self.assertEqual(
                browser_store._linux_safe_storage_password(None), "from-env"
            )

    def test_linux_falls_back_to_peanuts_without_keyring(self):
        with (
            patch.dict("os.environ", {}, clear=True),
            patch.object(browser_store.subprocess, "run", side_effect=OSError),
        ):
            self.assertEqual(
                browser_store._linux_safe_storage_password(None), "peanuts"
            )


class TestCiphers(unittest.TestCase):
    key16 = b"k" * 16
    key32 = b"k" * 32

    def test_cbc_round_trip(self):
        blob = browser_store.encode_password(self.key16, "S3cret!-value", "linux")
        self.assertTrue(blob.startswith(b"v10"))
        self.assertNotIn(b"S3cret", blob)
        self.assertEqual(
            browser_store.decode_password(self.key16, blob, "linux"), "S3cret!-value"
        )

    def test_cbc_uses_pkcs7_padding(self):
        # 16-byte password needs a full extra block of padding.
        blob = browser_store.encode_password(self.key16, "x" * 16, "macos")
        self.assertEqual((len(blob) - 3) % 16, 0)
        self.assertEqual(len(blob) - 3, 32)

    def test_cbc_wrong_key_raises(self):
        blob = browser_store.encode_password(self.key16, "value", "linux")
        with self.assertRaises(browser_store.SyncError):
            browser_store.decode_password(b"z" * 16, blob, "linux")

    def test_gcm_round_trip(self):
        blob = browser_store.encode_password(self.key32, "S3cret!-value", "windows")
        self.assertEqual(len(blob), 3 + 12 + len("S3cret!-value") + 16)
        self.assertEqual(
            browser_store.decode_password(self.key32, blob, "windows"),
            "S3cret!-value",
        )

    def test_cbc_rejects_non_v10(self):
        with self.assertRaises(browser_store.SyncError):
            browser_store.decode_password(self.key16, b"v20xxxx", "linux")


class TestProcessDetection(unittest.TestCase):
    def test_detects_macos_style_process_name(self):
        with patch.object(
            browser_store, "_process_names", return_value=["Brave Browser"]
        ):
            self.assertTrue(browser_store.is_browser_running("brave"))
            self.assertFalse(browser_store.is_browser_running("chrome"))

    def test_any_browser_when_unspecified(self):
        with patch.object(
            browser_store, "_process_names", return_value=["msedge.exe"]
        ):
            self.assertTrue(browser_store.is_browser_running(None))

    def test_no_match(self):
        with patch.object(
            browser_store, "_process_names", return_value=["notepad.exe"]
        ):
            self.assertFalse(browser_store.is_browser_running("brave"))

    def test_crash_handler_helpers_do_not_count(self):
        # Brave leaves these running after the browser exits; they do not lock
        # Login Data, so they must not block the sync.
        with patch.object(
            browser_store,
            "_process_names",
            return_value=["BraveCrashHandler.exe", "BraveCrashHandler64.exe"],
        ):
            self.assertFalse(browser_store.is_browser_running("brave"))

    def test_edge_webview_does_not_count_as_edge(self):
        with patch.object(
            browser_store, "_process_names", return_value=["msedgewebview2.exe"]
        ):
            self.assertFalse(browser_store.is_browser_running("edge"))


class TestPlatformDispatch(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.user_data = Path(self._tmp.name)
        (self.user_data / "Default").mkdir(parents=True)
        self.db = self.user_data / "Default" / "Login Data"
        connection = sqlite3.connect(self.db)
        connection.execute(
            """
            CREATE TABLE logins (
                id INTEGER PRIMARY KEY,
                origin_url TEXT,
                signon_realm TEXT,
                username_value TEXT,
                password_value BLOB,
                date_password_modified INTEGER DEFAULT 0,
                date_last_used INTEGER DEFAULT 0
            )
            """
        )
        connection.execute(
            "INSERT INTO logins (origin_url, signon_realm, username_value, password_value) "
            "VALUES (?, ?, ?, ?)",
            ("https://example.com/login", "https://example.com/", "me@example.com", b"v20-old"),
        )
        connection.commit()
        connection.close()

    def tearDown(self):
        self._tmp.cleanup()

    def _update(self, platform: str, key: bytes):
        with (
            patch.object(browser_store, "_platform", return_value=platform),
            patch.object(browser_store, "load_master_key", return_value=key),
            patch.object(browser_store, "is_browser_running", return_value=False),
        ):
            return browser_store.update_logins(
                self.user_data,
                [
                    browser_store.LoginUpdate(
                        site="example.com",
                        url="https://example.com/login",
                        username="me@example.com",
                        new_password=NEW_VALUE,
                    )
                ],
            )

    def test_linux_writes_cbc(self):
        result = self._update("linux", b"k" * 16)
        self.assertEqual(result[0].status, "updated")
        connection = sqlite3.connect(self.db)
        try:
            blob = connection.execute(
                "SELECT password_value FROM logins"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(
            browser_store.decode_password(b"k" * 16, blob, "linux"), NEW_VALUE
        )

    def test_windows_writes_gcm(self):
        result = self._update("windows", b"k" * 32)
        self.assertEqual(result[0].status, "updated")
        connection = sqlite3.connect(self.db)
        try:
            blob = connection.execute(
                "SELECT password_value FROM logins"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(
            browser_store.decode_password(b"k" * 32, blob, "windows"), NEW_VALUE
        )


class TestBraveShim(unittest.TestCase):
    def test_shim_defaults_to_brave(self):
        with patch.object(
            brave_shim, "_resolve_user_data_dir", return_value=Path("/x")
        ) as mocked:
            brave_shim.resolve_user_data_dir()
        mocked.assert_called_once_with(None, browser="brave")

    def test_shim_exports_sync_error_alias(self):
        self.assertIs(brave_shim.BraveSyncError, browser_store.SyncError)


if __name__ == "__main__":
    unittest.main()
