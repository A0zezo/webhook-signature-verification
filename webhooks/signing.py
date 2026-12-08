"""HMAC webhook signatures: sign with a timestamp, verify with a tolerance window.

Header format (the one Stripe popularised): `t=<unix seconds>,v1=<hex>[,v1=<hex>...]`
The signature covers `"<timestamp>." + raw_body`, so the body must be the exact
bytes that were sent - re-serialising JSON breaks it.
"""
from __future__ import annotations

import hashlib
import hmac
import time

DEFAULT_TOLERANCE = 300  # seconds


class SignatureError(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _signature(secret: str, timestamp: int, payload: bytes) -> str:
    signed = f"{timestamp}.".encode() + payload
    return hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()


def sign(payload: bytes, secret: str, timestamp: int | None = None) -> str:
    """Build the signature header for a payload."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes; the signature covers the raw body")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    return f"t={ts},v1={_signature(secret, ts, bytes(payload))}"


def parse_header(header: str | None):
    """Returns (timestamp, [signatures]). Raises SignatureError on bad input."""
    if not header:
        raise SignatureError("missing")
    timestamp = None
    signatures = []
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                raise SignatureError("malformed") from None
        elif key == "v1":
            if value:
                signatures.append(value)
    if timestamp is None or not signatures:
        raise SignatureError("malformed")
    return timestamp, signatures


def verify(payload: bytes, secret: str, header: str | None,
           now: int | None = None, tolerance: int = DEFAULT_TOLERANCE) -> int:
    """Returns the signed timestamp, or raises SignatureError with a reason."""
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes; the signature covers the raw body")
    timestamp, signatures = parse_header(header)
    now = int(time.time()) if now is None else int(now)
    if now - timestamp > tolerance:
        raise SignatureError("stale")
    if timestamp - now > tolerance:
        raise SignatureError("future")
    expected = _signature(secret, timestamp, bytes(payload))
    # compare_digest is constant time, so a wrong signature cannot be guessed byte by byte.
    # Several v1 values are accepted so a secret can be rotated without downtime.
    if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
        raise SignatureError("mismatch")
    return timestamp
