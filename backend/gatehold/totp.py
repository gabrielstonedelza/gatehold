"""Codes from an authenticator app (RFC 6238, as the apps use it: SHA-1, six digits, 30 seconds)."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

STEP = 30
DIGITS = 6
DRIFT = 1
"""Steps either side of now that are still accepted, for clocks that are a little off."""


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def uri(secret: str, account: str, issuer: str = "Gatehold") -> str:
    """What the app reads from a QR code."""
    label = f"{quote(issuer)}:{quote(account)}"
    query = urlencode({"secret": secret, "issuer": issuer, "digits": DIGITS, "period": STEP})
    return f"otpauth://totp/{label}?{query}"


def code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10**DIGITS).zfill(DIGITS)


def now_step(at: float | None = None) -> int:
    return int((time.time() if at is None else at) // STEP)


def match(secret: str, given: str, after: int | None, at: float | None = None) -> int | None:
    """The step of the code, if it is right. ``after`` is the last step that was used: a code is
    accepted once, so that one that was seen cannot be used again."""
    given = "".join(given.split())
    if len(given) != DIGITS or not given.isdigit():
        return None
    current = now_step(at)
    found = None
    # Every candidate is compared, so that the time taken does not tell which one matched.
    for step in range(current - DRIFT, current + DRIFT + 1):
        if hmac.compare_digest(code(secret, step), given) and (after is None or step > after):
            found = step
    return found
