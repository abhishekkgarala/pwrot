from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot import browser_store as brave  # noqa: E402
from pwrot.models import AccountResult, Status  # noqa: E402

NEW_VALUE = "TestOnly-Value-1!"


class TestBraveSync(unittest.TestCase):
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
            (
                "https://app.example.com/signup",
                "https://app.example.com/",
                "me@example.com",
                b"v20-old-blob",
            ),
        )
        connection.commit()
        connection.close()
        self.key = b"k" * 32

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, updates, **kwargs):
        with (
            patch.object(brave, "load_master_key", return_value=self.key),
            patch.object(brave, "is_browser_running", return_value=False),
        ):
            return brave.update_logins(self.user_data, updates, **kwargs)

    def _rows(self):
        connection = sqlite3.connect(self.db)
        try:
            return connection.execute(
                "SELECT origin_url, username_value, password_value, "
                "date_password_modified, date_last_used FROM logins"
            ).fetchall()
        finally:
            connection.close()

    def test_host_matching_ignores_www_and_path(self):
        self.assertEqual(brave._host("https://www.example.com/login"), "example.com")
        self.assertEqual(brave._host("example.com/signin"), "example.com")
        self.assertEqual(brave._host(""), "")

    def test_v10_round_trip(self):
        blob = brave.encode_v10(self.key, "S3cret!-value")
        self.assertTrue(blob.startswith(b"v10"))
        self.assertEqual(brave.decode_v10(self.key, blob), "S3cret!-value")

    def test_updates_existing_login_and_creates_backup(self):
        result = self._run(
            [
                brave.LoginUpdate(
                    site="app.example.com",
                    url="https://app.example.com/signin",
                    username="me@example.com",
                    new_password=NEW_VALUE,
                )
            ]
        )
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].status, "updated")
        self.assertEqual(result[0].matched, ["https://app.example.com/signup"])

        rows = self._rows()
        self.assertEqual(len(rows), 1)
        origin, username, blob, modified, last_used = rows[0]
        self.assertEqual(origin, "https://app.example.com/signup")
        self.assertEqual(username, "me@example.com")
        self.assertTrue(blob.startswith(b"v10"))
        self.assertEqual(brave.decode_password(self.key, blob), NEW_VALUE)
        self.assertGreater(modified, 0)
        self.assertEqual(last_used, 0)

        backups = list((self.user_data / "Default").glob("Login Data.pwrot-backup-*"))
        self.assertEqual(len(backups), 1)

    def test_missing_site_is_reported_not_written(self):
        result = self._run(
            [
                brave.LoginUpdate(
                    site="example.com",
                    url="https://example.com/login",
                    username="me@example.com",
                    new_password=NEW_VALUE,
                )
            ]
        )
        self.assertEqual(result[0].status, "not found")
        rows = self._rows()
        self.assertEqual(rows[0][2], b"v20-old-blob")

    def test_dry_run_does_not_write_or_back_up(self):
        result = self._run(
            [
                brave.LoginUpdate(
                    site="app.example.com",
                    url="https://app.example.com/signin",
                    username="me@example.com",
                    new_password=NEW_VALUE,
                )
            ],
            dry_run=True,
        )
        self.assertEqual(result[0].status, "updated")
        self.assertIn("dry run", result[0].reason)
        self.assertEqual(self._rows()[0][2], b"v20-old-blob")
        self.assertEqual(
            list((self.user_data / "Default").glob("Login Data.pwrot-backup-*")), []
        )

    def test_refuses_while_brave_running(self):
        with patch.object(brave, "is_browser_running", return_value=True):
            with self.assertRaises(brave.SyncError):
                brave.update_logins(
                    self.user_data,
                    [
                        brave.LoginUpdate(
                            site="app.example.com",
                            url="https://app.example.com/signin",
                            username="me@example.com",
                            new_password=NEW_VALUE,
                        )
                    ],
                )

    def test_updates_from_report_skips_unrotated_rows(self):
        report = Path(self._tmp.name) / "run.json"
        report.write_text(
            json.dumps(
                {
                    "results": [
                        {
                            "site": "app.example.com",
                            "url": "https://app.example.com/signin",
                            "username": "me@example.com",
                            "status": "updated",
                            "new_password": NEW_VALUE,
                        },
                        {
                            "site": "example.com",
                            "url": "https://example.com",
                            "username": "me@example.com",
                            "status": "needs human",
                            "new_password": "",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        updates = brave.updates_from_report(report)
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0].new_password, NEW_VALUE)

    def test_updates_from_report_rejects_masked_password(self):
        report = Path(self._tmp.name) / "masked.json"
        report.write_text(
            json.dumps(
                {
                    "results": [
                        {
                            "site": "app.example.com",
                            "url": "https://app.example.com/signin",
                            "username": "me@example.com",
                            "status": "updated",
                            "new_password": "",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with self.assertRaises(brave.SyncError):
            brave.updates_from_report(report)

    def test_updates_from_results_uses_status_enum(self):
        results = [
            AccountResult(
                site="app.example.com",
                url="https://app.example.com/signin",
                username="me@example.com",
                new_password=NEW_VALUE,
                status=Status.UPDATED,
            ),
            AccountResult(
                site="example.com",
                url="https://example.com",
                username="me@example.com",
                status=Status.NEEDS_HUMAN,
            ),
        ]
        updates = brave.updates_from_results(results)
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0].site, "app.example.com")


if __name__ == "__main__":
    unittest.main()
