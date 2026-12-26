"""Protocol v1 handshake payloads. The shared wire module owns the header."""

import secrets
from dataclasses import dataclass, field
from typing import ClassVar

from contracts import Kind, ProtocolError, encode_id, frame

NONCE_BYTES = 32
CIPHERTEXT_BYTES = 768
SIGNATURE_BYTES = 512
TAG_BYTES = 32


def _nonce() -> bytes:
    return secrets.token_bytes(NONCE_BYTES)


@dataclass(frozen=True)
class Hello:
    kind: ClassVar = Kind.HELLO
    customer_id: str
    locker_id: str
    na: bytes = field(default_factory=_nonce)


@dataclass(frozen=True)
class CustomerAuth:
    kind: ClassVar = Kind.CUSTOMER_AUTH
    ciphertext: bytes
    signature: bytes


@dataclass(frozen=True)
class LockerNonce:
    kind: ClassVar = Kind.LOCKER_NONCE
    nb: bytes = field(default_factory=_nonce)


@dataclass(frozen=True)
class CustomerFinished:
    kind: ClassVar = Kind.CUSTOMER_FINISHED
    tag: bytes


@dataclass(frozen=True)
class LockerFinished:
    kind: ClassVar = Kind.LOCKER_FINISHED
    tag: bytes


type Message = Hello | CustomerAuth | LockerNonce | CustomerFinished | LockerFinished


def _fixed(value: bytes, size: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != size:
        raise ProtocolError("invalid handshake field size")
    return value


def encode(message: Message) -> bytes:
    """Return a complete wire frame, including the six-byte header."""
    match message:
        case Hello(customer, locker, na):
            payload = encode_id(customer) + encode_id(locker) + _fixed(na, NONCE_BYTES)
        case CustomerAuth(ciphertext, signature):
            payload = _fixed(ciphertext, CIPHERTEXT_BYTES) + _fixed(signature, SIGNATURE_BYTES)
        case LockerNonce(nb):
            payload = _fixed(nb, NONCE_BYTES)
        case CustomerFinished(tag) | LockerFinished(tag):
            payload = _fixed(tag, TAG_BYTES)
        case _:
            raise ProtocolError("unknown handshake message")
    return frame(message.kind, payload)


def _read_id(payload: bytes, offset: int) -> tuple[str, int]:
    if offset >= len(payload) or payload[offset] == 0:
        raise ProtocolError("missing handshake identifier")
    end = offset + 1 + payload[offset]
    if end > len(payload):
        raise ProtocolError("truncated handshake identifier")
    try:
        return payload[offset + 1:end].decode("utf-8"), end
    except UnicodeDecodeError as error:
        raise ProtocolError("invalid UTF-8 identifier") from error


def decode(kind: Kind, payload: bytes) -> Message:
    """Parse exactly one payload returned by contracts.receive."""
    if not isinstance(kind, Kind) or not isinstance(payload, bytes):
        raise ProtocolError("invalid handshake payload")
    match kind:
        case Kind.HELLO:
            customer, offset = _read_id(payload, 0)
            locker, offset = _read_id(payload, offset)
            return Hello(customer, locker, _fixed(payload[offset:], NONCE_BYTES))
        case Kind.CUSTOMER_AUTH:
            _fixed(payload, CIPHERTEXT_BYTES + SIGNATURE_BYTES)
            return CustomerAuth(payload[:CIPHERTEXT_BYTES], payload[CIPHERTEXT_BYTES:])
        case Kind.LOCKER_NONCE:
            return LockerNonce(_fixed(payload, NONCE_BYTES))
        case Kind.CUSTOMER_FINISHED:
            return CustomerFinished(_fixed(payload, TAG_BYTES))
        case Kind.LOCKER_FINISHED:
            return LockerFinished(_fixed(payload, TAG_BYTES))
        case _:
            raise ProtocolError("unexpected handshake message")
