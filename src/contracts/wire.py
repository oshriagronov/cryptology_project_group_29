"""Version 1 framing. Cryptographic verification belongs to the receiving module."""

from enum import IntEnum
from struct import Struct
from typing import Protocol

VERSION = 1
MAX_PAYLOAD = 65536
HEADER = Struct(">BBI")


class ProtocolError(Exception):
    """Abort the connection without releasing application data."""


class Kind(IntEnum):
    HELLO = 1
    CUSTOMER_AUTH = 2
    LOCKER_NONCE = 3
    CUSTOMER_FINISHED = 4
    LOCKER_FINISHED = 5
    RECORD = 6


class Transport(Protocol):
    def sendall(self, data: bytes) -> None: ...
    def recv(self, size: int) -> bytes: ...


def encode_id(value: str) -> bytes:
    if not isinstance(value, str):
        raise ProtocolError("expected a text identifier")
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ProtocolError("invalid UTF-8 identifier") from error
    if not 1 <= len(raw) <= 255:
        raise ProtocolError("invalid identifier length")
    return bytes([len(raw)]) + raw


def frame(kind: Kind, payload: bytes) -> bytes:
    if not isinstance(kind, Kind) or not isinstance(payload, bytes) or len(payload) > MAX_PAYLOAD:
        raise ProtocolError("invalid frame")
    return HEADER.pack(VERSION, kind, len(payload)) + payload


def _read_exact(transport: Transport, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = transport.recv(size - len(data))
        if not chunk or len(chunk) > size - len(data):
            raise ProtocolError("incomplete or invalid read")
        data.extend(chunk)
    return bytes(data)


def receive(transport: Transport, expected: Kind) -> bytes:
    """Return one payload. The caller supplies the next legal kind for its state."""
    version, kind, size = HEADER.unpack(_read_exact(transport, HEADER.size))
    if version != VERSION or kind != expected or size > MAX_PAYLOAD:
        raise ProtocolError("unexpected frame header")
    return _read_exact(transport, size)
