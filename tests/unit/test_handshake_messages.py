"""Independent wire examples from docs/protocol.md, including the headers."""

from unittest.mock import Mock

import pytest

from contracts import Kind, ProtocolError, Role
from handshake import CustomerAuth, CustomerFinished, HandshakeState, Hello, LockerFinished, LockerNonce
from handshake.messages import decode, encode


@pytest.mark.parametrize(("message", "wire"), [
    (Hello("א", "L1", bytes(range(32))), bytes.fromhex("010100000026 02d790 024c31") + bytes(range(32))),
    (CustomerAuth(b"C" * 768, b"S" * 512), bytes.fromhex("010200000500") + b"C" * 768 + b"S" * 512),
    (LockerNonce(b"B" * 32), bytes.fromhex("010300000020") + b"B" * 32),
    (CustomerFinished(b"F" * 32), bytes.fromhex("010400000020") + b"F" * 32),
    (LockerFinished(b"L" * 32), bytes.fromhex("010500000020") + b"L" * 32),
])
def test_exact_wire_bytes(message, wire):
    assert encode(message) == wire
    assert decode(Kind(wire[1]), wire[6:]) == message
    for invalid in (wire[6:-1], wire[6:] + b"!"):
        with pytest.raises(ProtocolError):
            decode(message.kind, invalid)


def test_customer_signature_input_includes_hello_header_and_unframed_ciphertext():
    state = HandshakeState(Role.CUSTOMER, Mock())
    nonce = bytes(range(32))
    state.send(Hello("alice", "L1", nonce))
    hello = bytes.fromhex("010100000029") + b"\x05alice\x02L1" + nonce
    ciphertext = bytes(range(256)) * 3
    assert state.customer_signed_bytes(ciphertext) == b"G29/customer/v1" + hello + ciphertext


def test_nonces_are_drawn_per_message(monkeypatch):
    draws = iter([b"a" * 32, b"b" * 32, b"c" * 32, b"d" * 32])

    def draw(size):
        assert size == 32
        return next(draws)

    monkeypatch.setattr("handshake.messages.secrets.token_bytes", draw)
    assert Hello("C", "L").na == b"a" * 32
    assert LockerNonce().nb == b"b" * 32
    assert Hello("C", "L").na == b"c" * 32
    assert LockerNonce().nb == b"d" * 32


def test_ids_preserve_exact_utf8_at_limit():
    message = Hello("א" * 127 + "x", "L" * 255)
    wire = encode(message)
    assert len(wire) == 550
    assert decode(Kind.HELLO, wire[6:]) == message
    assert encode(Hello("é", "L", message.na)) != encode(Hello("e\u0301", "L", message.na))


@pytest.mark.parametrize("prefix", [
    b"", b"\x00\x01L", b"\x01C", b"\x01C\x00", b"\xffC", b"\x01C\xffL",
    b"\x01\xff\x01L", b"\x01C\x01\xff",
])
def test_invalid_hello_identifiers(prefix):
    with pytest.raises(ProtocolError):
        decode(Kind.HELLO, prefix + bytes(32))


@pytest.mark.parametrize("message", [
    Hello("", "L"), Hello("C", "א" * 128), Hello("C", "L", bytes(31)),
    CustomerAuth(bytes(767), bytes(513)), CustomerAuth(bytes(769), bytes(511)),
    LockerNonce(bytes(33)), CustomerFinished(bytearray(32)), LockerFinished(bytes(31)),
])
def test_invalid_outbound_fields(message):
    with pytest.raises(ProtocolError):
        encode(message)


def test_records_are_outside_handshake():
    with pytest.raises(ProtocolError):
        decode(Kind.RECORD, bytes(32))
