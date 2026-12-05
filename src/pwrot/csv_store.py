from __future__ import annotations

import csv
import os
import re
from pathlib import Path

from .models import Credential, domain_from_url
from .security import restrict_file


class CsvStoreError(RuntimeError):
    """Raised when the input CSV cannot be read or written."""


# Header aliases, in preference order. The first match wins.
_ALIASES: dict[str, tuple[str, ...]] = {
    "url": ("url", "origin", "website", "link", "site_url", "site"),
    "username": ("username", "user", "email", "e_mail", "login", "user_name"),
    "password": ("password", "pass", "passwd", "secret"),
    "totp": ("totp_secret", "totp", "otp", "otp_secret", "2fa", "two_factor"),
    "notes": ("notes", "note", "comment"),
}


def _normalise(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (value or "").strip().lower()).strip("_")


class CsvStore:
    """Read a login CSV and write updated passwords to a rotated copy.

    The input file is never modified. New passwords are written to
    ``<name>-rotated.csv`` (or an explicit ``output_path``) with the original
    headers and any unknown columns preserved.
    """

    def __init__(self, path: str | Path, output_path: str | Path | None = None):
        self.path = Path(path).expanduser().resolve()
        if not self.path.is_file():
            raise CsvStoreError(f"CSV not found: {self.path}")
        self.output_path = (
            Path(output_path).expanduser().resolve()
            if output_path is not None
            else self.path.with_name(f"{self.path.stem}-rotated{self.path.suffix}")
        )

        self.headers: list[str] = []
        self.rows: list[dict[str, str]] = []
        with self.path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            self.headers = [header.strip() for header in (reader.fieldnames or []) if header]
            for raw in reader:
                self.rows.append(
                    {
                        key.strip(): (value if value is not None else "")
                        for key, value in raw.items()
                        if key is not None
                    }
                )

        if not self.headers:
            raise CsvStoreError(f"CSV has no header row: {self.path}")
        if len(set(self.headers)) != len(self.headers):
            raise CsvStoreError(f"CSV has duplicate columns: {self.path}")

        self.columns = self._map_columns(self.headers)
        missing = [name for name in ("url", "password") if name not in self.columns]
        if missing:
            raise CsvStoreError(
                f"CSV must have columns for {', '.join(missing)} "
                f"(found: {', '.join(self.headers)})"
            )

    @staticmethod
    def _map_columns(headers: list[str]) -> dict[str, str]:
        by_normalised = {_normalise(header): header for header in headers}
        mapped: dict[str, str] = {}
        for field, aliases in _ALIASES.items():
            for alias in aliases:
                if alias in by_normalised:
                    mapped[field] = by_normalised[alias]
                    break
        return mapped

    def _value(self, row: dict[str, str], field: str) -> str:
        column = self.columns.get(field)
        return (row.get(column) or "") if column else ""

    def list_credentials(self) -> list[Credential]:
        """Return every row that has a URL and a password, in file order."""
        credentials: list[Credential] = []
        for index, row in enumerate(self.rows):
            password = self._value(row, "password").strip()
            url = self._value(row, "url").strip()
            site = domain_from_url(url)
            site = site.removeprefix("www.").rstrip(".")
            if not password or not url or not site:
                continue
            credentials.append(
                Credential(
                    id=str(index),
                    site=site,
                    url=url if "://" in url else f"https://{url}",
                    username=self._value(row, "username").strip(),
                    password=password,
                    notes=self._value(row, "notes"),
                    totp=self._value(row, "totp").strip(),
                    extra={"row": index, "csv": str(self.path)},
                )
            )
        return credentials

    def update_password(self, credential: Credential, new_password: str) -> None:
        try:
            index = int(credential.id)
        except (TypeError, ValueError) as exc:
            raise CsvStoreError(f"Invalid CSV row id: {credential.id!r}") from exc
        if not 0 <= index < len(self.rows):
            raise CsvStoreError(f"CSV row {index} is out of range")
        column = self.columns["password"]
        self.rows[index][column] = new_password
        self.save()

    def save(self) -> Path:
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.output_path.with_name(self.output_path.name + ".tmp")
        with tmp.open("w", encoding="utf-8", newline="") as handle:
            restrict_file(tmp)
            writer = csv.DictWriter(
                handle,
                fieldnames=self.headers,
                extrasaction="ignore",
                lineterminator="\r\n",
            )
            writer.writeheader()
            writer.writerows(self.rows)
        os.replace(tmp, self.output_path)
        restrict_file(self.output_path)
        return self.output_path
