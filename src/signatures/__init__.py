"""Classic ElGamal signatures for the v1 course simulator (HAC 11.63–11.64)."""

import secrets
from hashlib import sha256
from math import gcd

# RFC 3526 section 3 supplies only the prime. Protocol v1 selects the generator.
P = int.from_bytes(bytes.fromhex("""
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
"""), "big")
Q = (P - 1) // 2
G = P - 2
KEY_BYTES = 256
SIGNATURE_BYTES = 2 * KEY_BYTES

if pow(G, 2, P) == 1 or pow(G, Q, P) != P - 1:
    raise ValueError("invalid ElGamal generator")


def generate_key_pair() -> tuple[bytes, bytes]:
    """Return (public, private) as fixed-width unsigned big-endian bytes."""
    while True:
        x = 1 + secrets.randbelow(P - 2)
        if x != Q:  # The excluded exponent gives the order-two public value p - 1.
            break
    y = pow(G, x, P)
    return y.to_bytes(KEY_BYTES, "big"), x.to_bytes(KEY_BYTES, "big")


def _digest(message: bytes) -> int:
    return int.from_bytes(sha256(message).digest(), "big")


def sign(private_key: bytes, message: bytes) -> bytes:
    """Sign the caller's exact bytes, including the caller's domain prefix."""
    if not isinstance(private_key, bytes) or len(private_key) != KEY_BYTES:
        raise ValueError("invalid ElGamal private key")
    x = int.from_bytes(private_key, "big")
    if not 1 <= x <= P - 2 or x == Q:
        raise ValueError("invalid ElGamal private key")
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    h = _digest(message)
    while True:
        k = 1 + secrets.randbelow(P - 2)
        if gcd(k, P - 1) != 1:
            continue
        r = pow(G, k, P)
        s = (h - x * r) * pow(k, -1, P - 1) % (P - 1)
        if s != 0:
            return r.to_bytes(KEY_BYTES, "big") + s.to_bytes(KEY_BYTES, "big")


def _valid_public_key(key: bytes) -> bool:
    return isinstance(key, bytes) and len(key) == KEY_BYTES and 1 < int.from_bytes(key, "big") < P - 1


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Reject malformed inputs before evaluating the verification equation."""
    if not _valid_public_key(public_key):
        return False
    if not isinstance(signature, bytes) or len(signature) != SIGNATURE_BYTES:
        return False
    if not isinstance(message, bytes):
        return False

    y = int.from_bytes(public_key, "big")
    r = int.from_bytes(signature[:KEY_BYTES], "big")
    s = int.from_bytes(signature[KEY_BYTES:], "big")
    if not 1 <= r < P or not 1 <= s < P - 1:
        return False

    expected = pow(G, _digest(message), P)
    actual = pow(y, r, P) * pow(r, s, P) % P
    return actual == expected
