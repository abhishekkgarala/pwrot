from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .security import restrict_file


class AuditLog:
    """Append-only JSONL audit trail. Never write secrets here."""

    def __init__(self, path: Path | None):
        self.path = path
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, action: str, **fields) -> None:
        if self.path is None:
            return
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "action": action,
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            restrict_file(self.path)
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
