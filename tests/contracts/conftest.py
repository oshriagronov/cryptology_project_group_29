"""Fixtures for track development. Load from tests only, never from application code."""

from dataclasses import dataclass
from hashlib import shake_256

import pytest

from contracts import ConfirmedSession, ProtocolError, Role, TrafficKeys


class FakeKem:
    def generate_key_pair(self):
        return b"P" * 800, b"S" * 1632

    def encapsulate(self, public_key):
        if public_key != b"P" * 800:
            raise ProtocolError("unknown fixture public key")
        return b"C" * 768, b"K" * 32

    def decapsulate(self, private_key, ciphertext):
        if private_key != b"S" * 1632 or len(ciphertext) != 768:
            raise ProtocolError("invalid fixture inputs")
        return (b"K" if ciphertext == b"C" * 768 else b"?") * 32


class FakeSignatures:
    """Public and private handles are identical in this test double."""

    def __init__(self):
        self.next_id = 0

    def generate_key_pair(self):
        self.next_id += 1
        handle = self.next_id.to_bytes(256, "big")
        return handle, handle

    def sign(self, private_key, message):
        return shake_256(private_key + message).digest(512)

    def verify(self, public_key, message, signature):
        return self.sign(public_key, message) == signature


class FakeTransport:
    def __init__(self):
        self.buffer = bytearray()

    def sendall(self, data):
        self.buffer.extend(data)

    def recv(self, size):
        count = min(size, 3)  # force fragmented reads
        chunk = bytes(self.buffer[:count])
        del self.buffer[:count]
        return chunk


class FakeChannel:
    """Opaque handles for testing delivery without implementing encryption."""

    def __init__(self):
        self.pending = {}
        self.next_id = 0

    def seal(self, plaintext):
        handle = self.next_id.to_bytes(8, "big")
        self.next_id += 1
        self.pending[handle] = plaintext
        return handle

    def open(self, record):
        if record not in self.pending:
            raise ProtocolError("unknown or consumed fixture")
        return self.pending.pop(record)


@pytest.fixture
def fake_kem():
    return FakeKem()


@pytest.fixture
def fake_signatures():
    return FakeSignatures()


@pytest.fixture
def fake_transport():
    return FakeTransport()


@pytest.fixture
def fake_channel():
    return FakeChannel()


@pytest.fixture
def sessions():
    request = TrafficKeys(b"A" * 16, b"B" * 32)
    reply = TrafficKeys(b"C" * 16, b"D" * 32)
    return (
        ConfirmedSession("alice", "L1", Role.CUSTOMER, bytes(32), request, reply, True),
        ConfirmedSession("alice", "L1", Role.LOCKER, bytes(32), reply, request, True),
    )


@dataclass(frozen=True)
class ExampleOrder:
    order_id: str = "O1"
    customer_id: str = "alice"
    locker_id: str = "L1"
    parcel_id: str = "P1"
    counter: int = 1
    issued_at: int = 1700000000
    expires_at: int = 1700086400


@pytest.fixture
def signed_order(fake_signatures):
    order = ExampleOrder()
    message = bytes.fromhex(
        "4732392f6f726465722f7631 024f31 05616c696365 024c31 025031"
        " 0000000000000001 000000006553f100 0000000065554280"
    )
    public, private = fake_signatures.generate_key_pair()
    signature = fake_signatures.sign(private, message)

    def verify_courier(data, sig):
        return fake_signatures.verify(public, data, sig)

    return order, message, signature, verify_courier
