"""O-07 checks at the public Handshake boundary."""

import hmac
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from socket import socketpair
from unittest.mock import Mock

import pytest

from contracts import ConfirmedSession, Handshake, Kind, ProtocolError, Role, TrustStore, frame
import handshake
import signatures


@pytest.fixture
def peers(fake_kem, fake_signatures, tmp_path, monkeypatch):
    return make_peers(fake_kem, fake_signatures, tmp_path, monkeypatch)


@pytest.fixture
def elgamal_peers(fake_kem, tmp_path, monkeypatch):
    return make_peers(fake_kem, signatures, tmp_path, monkeypatch)


def make_peers(fake_kem, signer, tmp_path, monkeypatch):
    monkeypatch.setattr("handshake.replay._DATABASE", tmp_path / "replay.sqlite3")
    trust = Mock(spec=TrustStore)
    trust.customer_public.return_value, customer_key = signer.generate_key_pair()
    trust.locker_public.return_value, locker_key = fake_kem.generate_key_pair()
    provider: Handshake = handshake

    def run(role, stream):
        customer = role is Role.CUSTOMER
        return provider.establish_session(
            role, stream, "alice" if customer else None, "L1",
            customer_key if customer else locker_key, trust, fake_kem, signer,
        )

    return run


def connect(peers, change_kind=None, change=None):
    phone, locker = socketpair()
    frames = {}

    def endpoint(sock):
        stream = Mock(wraps=sock)

        def send(data):
            kind = Kind(data[1])
            frames[kind] = data
            sock.sendall(change(data) if kind == change_kind else data)

        stream.sendall.side_effect = send
        return stream

    with phone, locker, ThreadPoolExecutor(max_workers=2) as pool:
        phone.settimeout(3)
        locker.settimeout(3)
        client = pool.submit(peers, Role.CUSTOMER, endpoint(phone))
        server = pool.submit(peers, Role.LOCKER, endpoint(locker))
    return client, server, frames


def test_confirmed_sessions_and_wire_tags(peers):
    client, server, frames = connect(peers)
    customer, locker = client.result(), server.result()
    for session, role in ((customer, Role.CUSTOMER), (locker, Role.LOCKER)):
        assert isinstance(session, ConfirmedSession) and session.confirmed
        assert (session.customer_id, session.locker_id, session.role) == ("alice", "L1", role)
        assert set(vars(session)) == {
            "customer_id", "locker_id", "role", "session_id", "outbound", "inbound", "confirmed"
        }
    assert customer.session_id == locker.session_id
    assert customer.outbound == locker.inbound
    assert customer.inbound == locker.outbound

    hello, auth, nonce, f, l = frames.values()
    transcript = sha256(hello + auth + nonce).digest()
    prk = hmac.new(hello[-32:] + nonce[-32:], b"K" * 32, "sha256").digest()

    def tag(direction, message):
        info = b"G29/v1/" + direction + b"/finished" + transcript + b"\x01"
        key = hmac.new(prk, info, "sha256").digest()
        return hmac.new(key, message, "sha256").digest()

    assert f == frame(Kind.CUSTOMER_FINISHED, tag(b"c2l", b"customer" + transcript))
    assert l == frame(Kind.LOCKER_FINISHED, tag(b"l2c", b"locker" + transcript + f))


@pytest.mark.parametrize("kind", [Kind.CUSTOMER_FINISHED, Kind.LOCKER_FINISHED])
@pytest.mark.parametrize("change", [
    pytest.param(lambda data: data[:-1] + bytes([data[-1] ^ 1]), id="altered-tag"),
    pytest.param(lambda data: frame(Kind(data[1]), data[6:-1]), id="short-tag"),
    pytest.param(lambda data: frame(Kind.RECORD, bytes(89)), id="early-record"),
])
def test_invalid_finished_closes_receiver(peers, kind, change):
    client, server, frames = connect(peers, kind, change)
    assert isinstance(client.exception(), ProtocolError)
    if kind == Kind.CUSTOMER_FINISHED:
        assert isinstance(server.exception(), ProtocolError)
        assert Kind.LOCKER_FINISHED not in frames
    else:
        # The locker can only observe that its final write succeeded.
        assert server.result().confirmed


def test_different_secrets_prevent_confirmation(peers, fake_kem):
    fake_kem.decapsulate = Mock(return_value=bytes(32))
    client, server, frames = connect(peers)
    assert isinstance(client.exception(), ProtocolError)
    assert isinstance(server.exception(), ProtocolError)
    assert Kind.LOCKER_FINISHED not in frames


def test_failed_final_write_aborts_both_peers(peers):
    def fail(data):
        raise BrokenPipeError

    client, server, frames = connect(peers, Kind.LOCKER_FINISHED, fail)
    assert Kind.LOCKER_FINISHED in frames
    assert isinstance(server.exception(), ProtocolError)
    assert isinstance(client.exception(), ProtocolError)


@pytest.mark.parametrize("failure", [TimeoutError, OSError, RuntimeError])
def test_exchange_failure_closes_transport(peers, failure):
    stream = Mock()
    stream.recv.side_effect = failure("private detail")
    with pytest.raises(ProtocolError, match="^handshake failed$") as error:
        peers(Role.LOCKER, stream)
    assert error.value.__context__ is None
    stream.close.assert_called_once_with()
    stream.sendall.assert_not_called()


def test_replay_of_confirmed_handshake_stops_before_nonce(peers, fake_transport, fake_kem):
    client, server, frames = connect(peers)
    assert client.result().confirmed and server.result().confirmed
    fake_kem.decapsulate = Mock(wraps=fake_kem.decapsulate)
    fake_transport.sendall(frames[Kind.HELLO] + frames[Kind.CUSTOMER_AUTH]
                           + frames[Kind.CUSTOMER_FINISHED])
    stream = Mock(wraps=fake_transport)
    stream.close = Mock()
    with pytest.raises(ProtocolError, match="^handshake failed$"):
        peers(Role.LOCKER, stream)
    fake_kem.decapsulate.assert_not_called()
    stream.sendall.assert_not_called()
    stream.close.assert_called_once_with()


@pytest.mark.parametrize("kind, change", [
    pytest.param(Kind.HELLO, lambda data: data[:-1] + bytes([data[-1] ^ 1]), id="changed-Na"),
    pytest.param(Kind.CUSTOMER_AUTH, lambda data: data[:6] + b"D" + data[7:], id="changed-C"),
    pytest.param(Kind.CUSTOMER_AUTH, lambda data: frame(Kind.CUSTOMER_AUTH, data[6:-512]),
                 id="missing-signature"),
    pytest.param(Kind.CUSTOMER_AUTH, lambda data: data[:-512] + bytes(512), id="forged-signature"),
])
def test_invalid_customer_auth_stops_before_decapsulation(elgamal_peers, fake_kem, kind, change):
    fake_kem.decapsulate = Mock(wraps=fake_kem.decapsulate)
    client, server, frames = connect(elgamal_peers, kind, change)
    assert isinstance(server.exception(), ProtocolError)
    assert isinstance(client.exception(), ProtocolError)
    fake_kem.decapsulate.assert_not_called()
    assert list(frames) == [Kind.HELLO, Kind.CUSTOMER_AUTH]


def test_old_customer_finished_fails_on_fresh_connection(elgamal_peers):
    client, server, previous = connect(elgamal_peers)
    customer, locker = client.result(), server.result()
    assert customer.confirmed and locker.confirmed
    assert customer.session_id == locker.session_id
    assert customer.outbound == locker.inbound
    assert customer.inbound == locker.outbound

    client, server, current = connect(
        elgamal_peers, Kind.CUSTOMER_FINISHED, lambda _: previous[Kind.CUSTOMER_FINISHED]
    )
    assert current[Kind.HELLO] != previous[Kind.HELLO]
    assert current[Kind.CUSTOMER_FINISHED] != previous[Kind.CUSTOMER_FINISHED]
    assert isinstance(server.exception(), ProtocolError)
    assert isinstance(client.exception(), ProtocolError)
    assert Kind.LOCKER_FINISHED not in current


@pytest.mark.parametrize("kind", [Kind.HELLO, Kind.CUSTOMER_AUTH, Kind.LOCKER_NONCE])
@pytest.mark.parametrize("change", [
    pytest.param(lambda data: frame(Kind(data[1]), data[6:] + b"x"), id="trailing-byte"),
    pytest.param(lambda data: frame(Kind.CUSTOMER_AUTH if data[1] == Kind.HELLO else Kind.HELLO,
                                    data[6:]), id="wrong-step"),
    pytest.param(lambda data: frame(Kind.RECORD, bytes(89)), id="unexpected-record"),
])
def test_invalid_exchange_frame_closes_both_peers(peers, kind, change):
    client, server, frames = connect(peers, kind, change)
    assert isinstance(client.exception(), ProtocolError)
    assert isinstance(server.exception(), ProtocolError)
    assert Kind.CUSTOMER_FINISHED not in frames
    if kind != Kind.LOCKER_NONCE:
        assert Kind.LOCKER_NONCE not in frames
