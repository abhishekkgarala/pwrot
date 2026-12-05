from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, urlparse


def _seed_parts(seed: str) -> tuple[str, int, int, str]:
    """Accept a raw base32 seed or an otpauth:// URI."""
    value = (seed or "").strip()
    if value.lower().startswith("otpauth://"):
        parsed = urlparse(value)
        params = parse_qs(parsed.query)
        secret = (params.get("secret") or [""])[0]
        digits = int((params.get("digits") or ["6"])[0])
        period = int((params.get("period") or ["30"])[0])
        algorithm = (params.get("algorithm") or ["SHA1"])[0].upper()
        return secret, digits, period, algorithm
    return value, 6, 30, "SHA1"


def generate_totp(
    seed: str,
    at: float | None = None,
    digits: int | None = None,
    period: int | None = None,
    algorithm: str | None = None,
) -> str:
    """Generate a TOTP code from a base32 seed or otpauth:// URI."""
    secret, default_digits, default_period, default_algorithm = _seed_parts(seed)
    if not secret:
        raise ValueError("empty TOTP seed")
    digits = digits or default_digits
    period = period or default_period
    algorithm = (algorithm or default_algorithm).upper()
    normalized = secret.strip().replace(" ", "").upper()
    normalized += "=" * ((8 - len(normalized) % 8) % 8)
    try:
        key = base64.b32decode(normalized, casefold=True)
    except Exception as exc:
        raise ValueError("invalid base32 TOTP seed") from exc
    counter = int((time.time() if at is None else at) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algorithm.lower())).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**digits)).zfill(digits)


def seconds_left(seed: str, at: float | None = None) -> float:
    """Seconds until the current code rolls over (best effort)."""
    _, _, period, _ = _seed_parts(seed)
    now = time.time() if at is None else at
    return period - (now % period)
