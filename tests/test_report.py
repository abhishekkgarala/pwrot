from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from pwrot.models import AccountResult, Status  # noqa: E402
from pwrot.report import JsonReport  # noqa: E402

OLD_VALUE = "synthetic-old"
NEW_VALUE = "synthetic-new"


def result() -> AccountResult:
    return AccountResult(
        site="example.com",
        url="https://example.com",
        username="me@example.com",
        old_password=OLD_VALUE,
        new_password=NEW_VALUE,
        status=Status.UPDATED,
    )


class TestReportDefaults(unittest.TestCase):
    def test_report_is_masked_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = JsonReport(Path(tmp) / "run.json").write([result()], mode="live")
            payload = json.loads(path.read_text(encoding="utf-8"))
            row = payload["results"][0]
            self.assertNotIn("old_password", row)
            self.assertNotIn("new_password", row)
            self.assertEqual(row["status"], "updated")

    def test_plaintext_requires_explicit_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = JsonReport(Path(tmp) / "run.json", include_passwords=True)
            payload = json.loads(report.write([result()], mode="live").read_text(encoding="utf-8"))
            self.assertEqual(payload["results"][0]["new_password"], NEW_VALUE)


if __name__ == "__main__":
    unittest.main()
