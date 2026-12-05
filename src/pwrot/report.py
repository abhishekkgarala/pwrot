from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

from .models import AccountResult, Status
from .security import restrict_file


class JsonReport:
    """Write a run summary as JSON (atomic replace)."""

    def __init__(self, path: str | Path, include_passwords: bool = False):
        self.path = Path(path)
        self.include_passwords = include_passwords

    def write(self, results: list[AccountResult], mode: str = "") -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        counts = {status: 0 for status in Status}
        for result in results:
            counts[result.status] += 1
        payload = {
            "generated": datetime.now().isoformat(timespec="seconds"),
            "mode": mode or "n/a",
            "total": len(results),
            "updated": counts[Status.UPDATED],
            "needs_human": counts[Status.NEEDS_HUMAN],
            "failed": counts[Status.FAILED],
            "skipped": counts[Status.SKIPPED],
            "dry_run": counts[Status.DRY_RUN],
            "results": [result.to_dict(self.include_passwords) for result in results],
        }
        tmp = self.path.with_name(self.path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            restrict_file(tmp)
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        os.replace(tmp, self.path)
        restrict_file(self.path)
        return self.path
