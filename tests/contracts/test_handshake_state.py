"""Handshake sequencing over the shared three-byte fragmenting transport."""

from hashlib import sha256

import pytest

from contracts import Kind, ProtocolError, Role, frame
from handshake import CustomerAuth, CustomerFinished, HandshakeState, Hello, LockerFinished, LockerNonce

H = Hello("C1", "L1", bytes(range(32)))
A = CustomerAuth(b"C" * 768, b"S" * 512)
B = LockerNonce(b"B" * 32)
F = CustomerFinished(b"F" * 32)
L = LockerFinished(b"L" * 32)

# Written independently of the encoder so a changed header breaks the test.
HELLO = bytes.fromhex("010100000026 024331 024c31") + H.na
AUTH = bytes.fromhex("010200000500") + A.ciphertext + A.signature
NONCE = bytes.fromhex("010300000020") + B.nb
FINISHED = bytes.fromhex("010400000020") + F.tag
LAST = bytes.fromhex("010500000020") + L.tag


def test_both_roles_agree_on_exact_transcript(fake_transport):
    phone = HandshakeState(Role.CUSTOMER, fake_transport)
    locker = HandshakeState(Role.LOCKER, fake_transport)
    phone.send(H)
    signed = b"G29/customer/v1" + HELLO + A.ciphertext
    assert phone.customer_signed_bytes(A.ciphertext) == signed
    phone.send(A)
    assert fake_transport.buffer == HELLO + AUTH

    assert locker.receive() == H
    locker.accept()
    auth = locker.receive()
    assert auth == A
    assert locker.customer_signed_bytes(auth.ciphertext) == signed
    locker.accept()
    locker.send(B)
    assert phone.receive() == B
    phone.accept()

    expected = sha256(HELLO + AUTH + NONCE).digest()
    assert phone.transcript_hash == locker.transcript_hash == expected
    phone.send(F)
    assert locker.receive() == F
    locker.accept()
    assert phone.customer_finished_frame == locker.customer_finished_frame == FINISHED
    assert not phone.complete and not locker.complete
    locker.send(L)
    assert locker.complete
    assert phone.receive() == L
    assert not phone.complete
    phone.accept()
    assert phone.complete
    assert phone.transcript_hash == locker.transcript_hash == expected
    assert not fake_transport.buffer
    with pytest.raises(ProtocolError):
        phone.send(H)
    with pytest.raises(ProtocolError):
        locker.receive()


@pytest.mark.parametrize("bad", [
    b"", HELLO[:5], HELLO[:-1], b"\x02" + HELLO[1:], b"\x01\xff" + HELLO[2:],
    frame(Kind.HELLO, b"\x00"), frame(Kind.RECORD, b"early"), AUTH, NONCE, FINISHED,
])
def test_bad_first_frame_ends_exchange(fake_transport, bad):
    locker = HandshakeState(Role.LOCKER, fake_transport)
    fake_transport.sendall(bad)
    with pytest.raises(ProtocolError):
        locker.receive()
    fake_transport.sendall(HELLO)
    with pytest.raises(ProtocolError):
        locker.receive()


@pytest.mark.parametrize("unexpected", [HELLO, NONCE])
def test_locker_requires_auth_after_hello(fake_transport, unexpected):
    locker = HandshakeState(Role.LOCKER, fake_transport)
    fake_transport.sendall(HELLO + unexpected)
    locker.receive()
    locker.accept()
    with pytest.raises(ProtocolError):
        locker.receive()
    with pytest.raises(ProtocolError):
        locker.customer_signed_bytes(A.ciphertext)


def locker_after_nonce(transport):
    locker = HandshakeState(Role.LOCKER, transport)
    transport.sendall(HELLO + AUTH)
    locker.receive()
    locker.accept()
    locker.receive()
    locker.accept()
    locker.send(B)
    transport.buffer.clear()  # Simulate the phone reading B.
    return locker


def test_locker_finished_cannot_replace_customer_finished(fake_transport):
    locker = locker_after_nonce(fake_transport)
    fake_transport.sendall(LAST)
    with pytest.raises(ProtocolError):
        locker.receive()


def test_duplicate_customer_finished_cannot_complete_phone(fake_transport):
    phone = HandshakeState(Role.CUSTOMER, fake_transport)
    phone.send(H)
    phone.send(A)
    fake_transport.buffer.clear()
    fake_transport.sendall(NONCE)
    phone.receive()
    phone.accept()
    phone.send(F)
    # The loopback now contains F when the phone expects L.
    with pytest.raises(ProtocolError):
        phone.receive()
    assert not phone.complete


def test_phone_rejects_early_finished(fake_transport):
    phone = HandshakeState(Role.CUSTOMER, fake_transport)
    phone.send(H)
    phone.send(A)
    fake_transport.buffer.clear()
    fake_transport.sendall(FINISHED)
    with pytest.raises(ProtocolError):
        phone.receive()


def test_pending_nonce_cannot_enter_transcript(fake_transport):
    phone = HandshakeState(Role.CUSTOMER, fake_transport)
    phone.send(H)
    phone.send(A)
    fake_transport.buffer.clear()
    fake_transport.sendall(NONCE)
    assert phone.receive() == B
    with pytest.raises(ProtocolError):
        _ = phone.transcript_hash
    with pytest.raises(ProtocolError):
        phone.accept()


def test_pending_finished_cannot_enter_locker_tag_input(fake_transport):
    locker = locker_after_nonce(fake_transport)
    fake_transport.sendall(FINISHED)
    assert locker.receive() == F
    with pytest.raises(ProtocolError):
        _ = locker.customer_finished_frame


def test_pending_auth_blocks_locker_reply(fake_transport):
    locker = HandshakeState(Role.LOCKER, fake_transport)
    fake_transport.sendall(HELLO + AUTH)
    locker.receive()
    locker.accept()
    locker.receive()
    with pytest.raises(ProtocolError):
        locker.send(B)
    assert not fake_transport.buffer
    with pytest.raises(ProtocolError):
        locker.accept()


@pytest.mark.parametrize("action", [
    lambda state: state.receive(),
    lambda state: state.accept(),
    lambda state: state.send(A),
    lambda state: state.send(Hello("C", "L", b"")),
    lambda state: state.transcript_hash,
    lambda state: state.customer_finished_frame,
])
def test_illegal_operation_is_terminal(fake_transport, action):
    phone = HandshakeState(Role.CUSTOMER, fake_transport)
    with pytest.raises(ProtocolError):
        action(phone)
    with pytest.raises(ProtocolError):
        phone.send(H)
    assert not fake_transport.buffer


def test_abort_discards_pending_frame(fake_transport):
    locker = HandshakeState(Role.LOCKER, fake_transport)
    fake_transport.sendall(HELLO)
    locker.receive()
    locker.abort()
    with pytest.raises(ProtocolError):
        locker.accept()


def test_timeout_ends_exchange(fake_transport, monkeypatch):
    def timeout(size):
        raise TimeoutError

    locker = HandshakeState(Role.LOCKER, fake_transport)
    monkeypatch.setattr(fake_transport, "recv", timeout)
    with pytest.raises(ProtocolError) as failure:
        locker.receive()
    assert isinstance(failure.value.__cause__, TimeoutError)
    with pytest.raises(ProtocolError):
        locker.receive()


def test_failed_final_write_cannot_complete(fake_transport, monkeypatch):
    def disconnected(data):
        raise BrokenPipeError

    locker = locker_after_nonce(fake_transport)
    fake_transport.sendall(FINISHED)
    locker.receive()
    locker.accept()
    monkeypatch.setattr(fake_transport, "sendall", disconnected)
    with pytest.raises(ProtocolError):
        locker.send(L)
    assert not locker.complete
    with pytest.raises(ProtocolError):
        _ = locker.transcript_hash
