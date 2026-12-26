"""HOTP (RFC 4226): a PIN from a secret seed and a counter, using HMAC-SHA-1."""

import hashlib
import hmac
import secrets

PIN_DIGITS = 6
SEED_BYTES = 20  # RFC 4226 recommends 160 bits
MIN_SEED_BYTES = 16  # and requires at least 128
MAX_COUNTER = 2**64 - 1  # the counter is hashed as 8 bytes


class HotpError(Exception):
    """The seed or counter is malformed."""


def generate_seed() -> bytes:
    """Return a fresh random seed. Keep it secret: it produces every PIN."""
    return secrets.token_bytes(SEED_BYTES)


def generate(seed: bytes, counter: int) -> str:
    """Return the PIN as a string, because it may start with zeros."""
    if not isinstance(seed, bytes) or len(seed) < MIN_SEED_BYTES:
        raise HotpError(f"seed must be bytes, at least {MIN_SEED_BYTES} long")
    if type(counter) is not int or not 0 <= counter <= MAX_COUNTER:
        raise HotpError("counter must be an integer from 0 to 2**64 - 1")
    digest = hmac.digest(seed, counter.to_bytes(8, "big"), hashlib.sha1)
    # Dynamic truncation (RFC 4226, 5.3): the last 4 bits pick which 4 bytes to
    # use, and the top bit is dropped so the number is never negative.
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 10**PIN_DIGITS).zfill(PIN_DIGITS)


def verify(seed: bytes, counter: int, pin: str) -> bool:
    """Check a PIN for exactly this counter. A malformed PIN is simply wrong."""
    expected = generate(seed, counter)
    if not isinstance(pin, str) or not pin.isascii():
        return False
    return hmac.compare_digest(expected, pin)  # constant time
