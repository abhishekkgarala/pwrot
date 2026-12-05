from __future__ import annotations

import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.csv_store import CsvStore, CsvStoreError  # noqa: E402


class TestCsvStore(unittest.TestCase):
    def test_chrome_export_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Chrome Passwords.csv"
            path.write_text(
                "name,url,username,password,note\r\n"
                "Example,https://www.example.com/login,me,old-secret,hello\r\n",
                encoding="utf-8",
            )
            store = CsvStore(path)
            credentials = store.list_credentials()

            self.assertEqual(len(credentials), 1)
            self.assertEqual(credentials[0].site, "example.com")
            self.assertEqual(credentials[0].username, "me")
            self.assertEqual(credentials[0].password, "old-secret")

            store.update_password(credentials[0], "new,secret&123")

            self.assertIn("old-secret", path.read_text(encoding="utf-8"))
            self.assertTrue(store.output_path.is_file())
            with store.output_path.open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.reader(handle))
            self.assertEqual(rows[0], ["name", "url", "username", "password", "note"])
            self.assertEqual(rows[1][3], "new,secret&123")
            self.assertEqual(rows[1][4], "hello")

    def test_email_column_is_used_as_username(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "logins.csv"
            path.write_text(
                "url,email,password\nhttps://example.com,me@example.com,old\n",
                encoding="utf-8",
            )
            store = CsvStore(path)
            credential = store.list_credentials()[0]
            self.assertEqual(credential.username, "me@example.com")
            self.assertEqual(credential.email, "me@example.com")

    def test_totp_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "logins.csv"
            path.write_text(
                "url,username,password,totp_secret\n"
                "https://example.com,me,old,JBSWY3DPEHPK3PXP\n",
                encoding="utf-8",
            )
            credential = CsvStore(path).list_credentials()[0]
            self.assertEqual(credential.totp, "JBSWY3DPEHPK3PXP")

    def test_custom_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            path = base / "in.csv"
            path.write_text("url,password\nhttps://example.com,old\n", encoding="utf-8")
            store = CsvStore(path, output_path=base / "out" / "result.csv")
            store.update_password(store.list_credentials()[0], "new")
            self.assertTrue((base / "out" / "result.csv").is_file())

    def test_missing_password_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text("url,username\nhttps://example.com,me\n", encoding="utf-8")
            with self.assertRaises(CsvStoreError):
                CsvStore(path)

    def test_duplicate_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.csv"
            path.write_text(
                "url,password,password\nhttps://example.com,a,b\n", encoding="utf-8"
            )
            with self.assertRaises(CsvStoreError):
                CsvStore(path)

    def test_rows_without_password_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "in.csv"
            path.write_text(
                "url,username,password\nhttps://example.com,me,old\n,,\n",
                encoding="utf-8",
            )
            self.assertEqual(len(CsvStore(path).list_credentials()), 1)


if __name__ == "__main__":
    unittest.main()
