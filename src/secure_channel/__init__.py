"""Noekeon/OFB encryption and authenticated protocol records."""

from hmac import compare_digest, new as hmac_new
from hashlib import sha256
from struct import Struct

from contracts import ConfirmedSession, ProtocolError, Role
from contracts.wire import HEADER, Kind, frame


BLOCK_BYTES = 16
TAG_BYTES = 32
MAX_PLAINTEXT_BYTES = 65447
RECORD_OVERHEAD = 89
_U64 = Struct(">Q")
_ZERO_U64 = b"\x00" * 8
_ROUND_CONSTANTS = (
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A, 0xD4,
)


def _require_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) != BLOCK_BYTES:
        raise ProtocolError("invalid Noekeon key")


def _require_block(block: bytes) -> None:
    if not isinstance(block, bytes) or len(block) != BLOCK_BYTES:
        raise ProtocolError("invalid Noekeon block")


def _mask(value: int) -> int:
    return value & 0xFFFFFFFF


def _rol(value: int, count: int) -> int:
    value = _mask(value)
    count %= 32
    return _mask((value << count) | (value >> (32 - count)))


def _unpack_block(block: bytes) -> tuple[int, int, int, int]:
    return (
        int.from_bytes(block[0:4], "big"),
        int.from_bytes(block[4:8], "big"),
        int.from_bytes(block[8:12], "big"),
        int.from_bytes(block[12:16], "big"),
    )


def _pack_block(words: tuple[int, int, int, int]) -> bytes:
    return b"".join(_mask(word).to_bytes(4, "big") for word in words)


def _theta(a0: int, a1: int, a2: int, a3: int,
           k0: int = 0, k1: int = 0, k2: int = 0, k3: int = 0
           ) -> tuple[int, int, int, int]:
    t02 = a0 ^ a2
    t02 = _mask(t02 ^ _rol(t02, 8) ^ _rol(t02, 24))

    a0 = _mask(a0 ^ k0)
    a1 = _mask(a1 ^ k1)
    a2 = _mask(a2 ^ k2)
    a3 = _mask(a3 ^ k3)

    t13 = a1 ^ a3
    t13 = _mask(t13 ^ _rol(t13, 8) ^ _rol(t13, 24))
    return (
        _mask(a0 ^ t13),
        _mask(a1 ^ t02),
        _mask(a2 ^ t13),
        _mask(a3 ^ t02),
    )


def _gamma(a0: int, a1: int, a2: int, a3: int
           ) -> tuple[int, int, int, int]:
    t = a3
    a1 ^= a3 | a2
    a3 = a0 ^ (a2 & ~a1)
    a2 = t ^ ~a1 ^ a2 ^ a3
    a1 ^= a3 | a2
    a0 = t ^ (a2 & a1)
    return tuple(_mask(word) for word in (a0, a1, a2, a3))


def encrypt_block(key: bytes, block: bytes) -> bytes:
    """Encrypt one 128-bit block with direct-key Noekeon."""
    _require_key(key)
    _require_block(block)

    a0, a1, a2, a3 = _unpack_block(block)
    k0, k1, k2, k3 = _unpack_block(key)

    for round_number in range(17):
        a0 = _mask(a0 ^ _ROUND_CONSTANTS[round_number])
        a0, a1, a2, a3 = _theta(a0, a1, a2, a3, k0, k1, k2, k3)
        if round_number == 16:
            break
        a1 = _rol(a1, 1)
        a2 = _rol(a2, 5)
        a3 = _rol(a3, 2)
        a0, a1, a2, a3 = _gamma(a0, a1, a2, a3)
        a1 = _rol(a1, 31)
        a2 = _rol(a2, 27)
        a3 = _rol(a3, 30)

    return _pack_block((a0, a1, a2, a3))


def decrypt_block(key: bytes, block: bytes) -> bytes:
    """Decrypt one 128-bit block with direct-key Noekeon."""
    _require_key(key)
    _require_block(block)

    a0, a1, a2, a3 = _unpack_block(block)
    k0, k1, k2, k3 = _unpack_block(key)

    k0, k1, k2, k3 = _theta(k0, k1, k2, k3)

    for round_number in range(16, -1, -1):
        a0, a1, a2, a3 = _theta(a0, a1, a2, a3, k0, k1, k2, k3)
        a0 = _mask(a0 ^ _ROUND_CONSTANTS[round_number])
        if round_number == 0:
            break
        a1 = _rol(a1, 1)
        a2 = _rol(a2, 5)
        a3 = _rol(a3, 2)
        a0, a1, a2, a3 = _gamma(a0, a1, a2, a3)
        a1 = _rol(a1, 31)
        a2 = _rol(a2, 27)
        a3 = _rol(a3, 30)

    return _pack_block((a0, a1, a2, a3))


class Noekeon:
    def __init__(self, key: bytes):
        _require_key(key)
        self.key = key

    def encrypt_block(self, block: bytes) -> bytes:
        return encrypt_block(self.key, block)

    def decrypt_block(self, block: bytes) -> bytes:
        return decrypt_block(self.key, block)


def ofb_crypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Noekeon-OFB: full-block feedback, with the final block truncated."""
    _require_key(key)
    if not isinstance(iv, bytes) or len(iv) != BLOCK_BYTES:
        raise ProtocolError("invalid Noekeon IV")
    if not isinstance(data, bytes):
        raise ProtocolError("invalid OFB payload")

    feedback = iv
    output = bytearray()
    for offset in range(0, len(data), BLOCK_BYTES):
        feedback = encrypt_block(key, feedback)
        chunk = data[offset:offset + BLOCK_BYTES]
        output.extend(left ^ right for left, right in zip(chunk, feedback))
    return bytes(output)


def encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    return ofb_crypt(key, iv, plaintext)


def decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    return ofb_crypt(key, iv, ciphertext)


encrypt_ofb = encrypt
decrypt_ofb = decrypt


class Channel:
    """One authenticated record channel per confirmed session."""

    def __init__(self, session: ConfirmedSession):
        if not isinstance(session, ConfirmedSession) or session.confirmed is not True:
            raise ProtocolError("channel requires a confirmed session")
        self.session = session
        self.send_sequence = 0
        self.receive_sequence = 0
        self.closed = False

        if session.role is Role.CUSTOMER:
            self.outbound_direction = 0
            self.inbound_direction = 1
        elif session.role is Role.LOCKER:
            self.outbound_direction = 1
            self.inbound_direction = 0
        else:
            raise ProtocolError("invalid channel role")

    def _fail(self, message: str) -> None:
        self.closed = True
        raise ProtocolError(message)

    def seal(self, plaintext: bytes) -> bytes:
        if self.closed:
            raise ProtocolError("channel closed")
        if not isinstance(plaintext, bytes):
            raise ProtocolError("plaintext must be bytes")
        if len(plaintext) > MAX_PLAINTEXT_BYTES:
            raise ProtocolError("plaintext too large")
        if self.send_sequence >= 1 << 64:
            self.closed = True
            raise ProtocolError("sequence counter exhausted")

        sequence_bytes = _U64.pack(self.send_sequence)
        iv = _ZERO_U64 + sequence_bytes
        ciphertext = ofb_crypt(
            self.session.outbound.encryption,
            iv,
            plaintext,
        )
        payload_prefix = (
            self.session.session_id
            + bytes([self.outbound_direction])
            + sequence_bytes
            + iv
            + ciphertext
        )
        tag = hmac_new(
            self.session.outbound.mac,
            HEADER.pack(1, Kind.RECORD, len(payload_prefix) + TAG_BYTES) + payload_prefix,
            sha256,
        ).digest()
        record = frame(
            Kind.RECORD,
            payload_prefix + tag,
        )
        self.send_sequence += 1
        return record

    def open(self, record: bytes) -> bytes:
        if self.closed:
            raise ProtocolError("channel closed")
        if not isinstance(record, bytes):
            self._fail("record must be bytes")
        if len(record) < 95:
            self._fail("malformed record")
        if len(record) > 65536 + 6:
            self._fail("record too large")

        try:
            version, kind, payload_length = HEADER.unpack(record[:HEADER.size])
        except Exception:
            self._fail("malformed record header")
        if version != 1 or kind != Kind.RECORD:
            self._fail("unexpected record header")
        if payload_length != len(record) - HEADER.size:
            self._fail("malformed record length")
        if payload_length < RECORD_OVERHEAD:
            self._fail("malformed record payload")

        payload = record[HEADER.size:]
        sid = payload[:32]
        direction = payload[32]
        sequence_bytes = payload[33:41]
        iv = payload[41:57]
        ciphertext = payload[57:-32]
        tag = payload[-32:]

        if sid != self.session.session_id:
            self._fail("wrong session")
        if direction != self.inbound_direction:
            self._fail("wrong direction")

        if len(sequence_bytes) != 8:
            self._fail("malformed sequence")
        try:
            sequence = _U64.unpack(sequence_bytes)[0]
        except Exception:
            self._fail("malformed sequence")
        if sequence != self.receive_sequence:
            self._fail("unexpected sequence")
        if iv != _ZERO_U64 + sequence_bytes:
            self._fail("invalid IV")

        payload_prefix = payload[:-32]
        expected = hmac_new(
            self.session.inbound.mac,
            record[:HEADER.size] + payload_prefix,
            sha256,
        ).digest()
        if not compare_digest(tag, expected):
            self._fail("invalid record tag")

        plaintext = ofb_crypt(
            self.session.inbound.encryption,
            iv,
            ciphertext,
        )
        if self.receive_sequence == (1 << 64) - 1:
            self.receive_sequence = 1 << 64
        else:
            self.receive_sequence += 1
        return plaintext
