"""Exercise both roles with test-only KEM keys and fragmented delivery."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from socket import socketpair
from unittest.mock import Mock

import pytest

import signatures
from contracts import Kind, ProtocolError, Role, TrustStore, frame
from handshake import CustomerAuth, Hello, LockerNonce
from handshake.exchange import exchange
from handshake.keys import derive_keys
from handshake.messages import encode


@pytest.fixture
def trust(fake_signatures, fake_kem, tmp_path, monkeypatch):
    monkeypatch.setattr("handshake.replay._DATABASE", tmp_path / "replay.sqlite3")
    store = Mock(spec=TrustStore)
    store.customer_public.side_effect = {"alice": fake_signatures.generate_key_pair()[0]}.__getitem__
    store.locker_public.side_effect = {"L1": fake_kem.generate_key_pair()[0]}.__getitem__
    return store


@pytest.mark.parametrize("real_signature", [False, True])
def test_exchange_over_duplex_stream(real_signature, trust, fake_kem, fake_signatures):
    signer = signatures if real_signature else fake_signatures
    public, private = signer.generate_key_pair()
    trust.customer_public.side_effect = {"alice": public}.__getitem__
    _, locker_key = fake_kem.generate_key_pair()
    phone, locker = socketpair()
    with phone, locker, ThreadPoolExecutor(max_workers=1) as pool:
        phone.settimeout(3)
        locker.settimeout(3)
        server = pool.submit(exchange, Role.LOCKER, locker, None, "L1", locker_key,
                             trust, fake_kem, signer)
        client = exchange(Role.CUSTOMER, phone, "alice", "L1", private, trust, fake_kem, signer)
        peer = server.result()
    trust.locker_public.assert_called_once_with("L1")
    trust.customer_public.assert_called_once_with("alice")
    assert client.hello == peer.hello
    assert client.nonce == peer.nonce
    assert client.secret == peer.secret == b"K" * 32
    assert client.state.transcript_hash == peer.state.transcript_hash
    customer = derive_keys(client)
    locker_keys = derive_keys(peer)
    assert customer.session_id == locker_keys.session_id
    assert customer.outbound == locker_keys.inbound
    assert customer.inbound == locker_keys.outbound
    assert customer.outbound_finished == locker_keys.inbound_finished
    assert customer.inbound_finished == locker_keys.outbound_finished
    mismatch = derive_keys(replace(peer, secret=bytes(32)))
    assert customer.outbound_finished != mismatch.inbound_finished
    assert not client.state.complete and not peer.state.complete
    assert repr(client.secret) not in repr(client)


def test_customer_signs_framed_hello_and_raw_ciphertext(fake_transport, trust, fake_kem, fake_signatures):
    _, private = fake_signatures.generate_key_pair()
    nonce = encode(LockerNonce())
    fake_transport.sendall(nonce)
    result = exchange(Role.CUSTOMER, fake_transport, "alice", "L1", private,
                      trust, fake_kem, fake_signatures)
    hello = encode(result.hello)
    ciphertext = b"C" * 768
    signature = fake_signatures.sign(private, b"G29/customer/v1" + hello + ciphertext)
    sent = hello + frame(Kind.CUSTOMER_AUTH, ciphertext + signature)
    assert fake_transport.buffer == sent
    assert result.state.transcript_hash == sha256(sent + nonce).digest()


@pytest.fixture
def signed_frames(trust, fake_signatures):
    hello = Hello("alice", "L1")
    ciphertext = b"C" * 768
    key = trust.customer_public("alice")
    signature = fake_signatures.sign(key, b"G29/customer/v1" + encode(hello) + ciphertext)
    return hello, CustomerAuth(ciphertext, signature)


@pytest.mark.parametrize("failure", [
    "wrong locker", "unknown customer", "wrong key", "changed nonce", "changed ciphertext",
    "forged signature", "missing signature",
])
def test_rejection_precedes_decapsulation(failure, signed_frames, fake_transport, trust, fake_kem, fake_signatures):
    locker_id = "L1"
    hello, auth = signed_frames
    if failure == "wrong locker":
        locker_id = "L2"
    elif failure == "unknown customer":
        hello = replace(hello, customer_id="other")
    elif failure == "wrong key":
        trust.customer_public.side_effect = {"alice": fake_signatures.generate_key_pair()[0]}.__getitem__
    elif failure == "changed nonce":
        hello = replace(hello, na=bytes(32))
    elif failure == "changed ciphertext":
        auth = replace(auth, ciphertext=b"D" * 768)
    elif failure == "forged signature":
        auth = replace(auth, signature=bytes(512))
    else:
        auth = replace(auth, signature=b"")
    fake_transport.sendall(encode(hello) + frame(Kind.CUSTOMER_AUTH, auth.ciphertext + auth.signature))
    stream = Mock(wraps=fake_transport)
    kem = Mock(wraps=fake_kem)
    with pytest.raises(ProtocolError):
        exchange(Role.LOCKER, stream, None, locker_id, b"S" * 1632,
                 trust, kem, fake_signatures)
    kem.decapsulate.assert_not_called()
    stream.sendall.assert_not_called()


@pytest.mark.parametrize("failure", [ValueError("provider failure"), b"", bytes(33), bytearray(32)])
def test_locker_requires_valid_secret(failure, signed_frames, fake_transport, trust, fake_kem, fake_signatures):
    hello, auth = signed_frames
    fake_transport.sendall(encode(hello) + encode(auth))
    kem = Mock(wraps=fake_kem)
    if isinstance(failure, Exception):
        kem.decapsulate.side_effect = failure
    else:
        kem.decapsulate.return_value = failure
    with pytest.raises(ProtocolError):
        exchange(Role.LOCKER, fake_transport, None, "L1", b"S" * 1632,
                 trust, kem, fake_signatures)
    kem.decapsulate.assert_called_once_with(b"S" * 1632, b"C" * 768)
    assert not fake_transport.buffer


def test_unknown_locker_stops_before_encapsulation(fake_transport, trust, fake_kem, fake_signatures):
    kem = Mock(wraps=fake_kem)
    with pytest.raises(ProtocolError):
        exchange(Role.CUSTOMER, fake_transport, "alice", "L2", b"x" * 256,
                 trust, kem, fake_signatures)
    kem.encapsulate.assert_not_called()
    assert not fake_transport.buffer


@pytest.mark.parametrize("failure", ["bad secret", "signing failure", "short nonce", "early Finished"])
def test_customer_stops_on_failure(failure, fake_transport, trust, fake_kem, fake_signatures):
    kem = Mock(wraps=fake_kem)
    signer = Mock(wraps=fake_signatures)
    if failure == "bad secret":
        kem.encapsulate.return_value = (b"C" * 768, bytes(31))
    elif failure == "signing failure":
        signer.sign.side_effect = ValueError("invalid private key")
    elif failure == "short nonce":
        fake_transport.sendall(frame(Kind.LOCKER_NONCE, bytes(31)))
    else:
        fake_transport.sendall(frame(Kind.CUSTOMER_FINISHED, bytes(32)))
    stream = Mock(wraps=fake_transport)
    with pytest.raises(ProtocolError):
        exchange(Role.CUSTOMER, stream, "alice", "L1", b"x" * 256, trust, kem, signer)
    if failure == "bad secret":
        signer.sign.assert_not_called()
    assert stream.sendall.call_count == (1 if failure in {"bad secret", "signing failure"} else 2)


def test_invalid_signature_does_not_burn_nonce(signed_frames, fake_transport, trust, fake_kem, fake_signatures):
    hello, auth = signed_frames
    args = (Role.LOCKER, fake_transport, None, "L1", b"S" * 1632, trust, fake_kem, fake_signatures)
    fake_transport.sendall(encode(hello) + encode(replace(auth, signature=bytes(512))))
    with pytest.raises(ProtocolError, match="signature rejected"):
        exchange(*args)
    fake_transport.sendall(encode(hello) + encode(auth))
    assert exchange(*args).hello == hello


def test_failed_exchange_keeps_reservation(signed_frames, fake_transport, trust, fake_kem, fake_signatures):
    hello, auth = signed_frames
    kem = Mock(wraps=fake_kem)
    kem.decapsulate.side_effect = ValueError
    args = (Role.LOCKER, fake_transport, None, "L1", b"S" * 1632, trust, kem, fake_signatures)
    fake_transport.sendall(encode(hello) + encode(auth))
    with pytest.raises(ProtocolError, match="exchange failed"):
        exchange(*args)

    # A fresh signature on a different ciphertext still uses the same (ID, Na).
    ciphertext = b"D" * 768
    key = trust.customer_public("alice")
    signature = fake_signatures.sign(key, b"G29/customer/v1" + encode(hello) + ciphertext)
    fake_transport.sendall(encode(hello) + encode(CustomerAuth(ciphertext, signature)))
    with pytest.raises(ProtocolError, match="replayed"):
        exchange(*args)
    kem.decapsulate.assert_called_once()
    assert not fake_transport.buffer


def test_storage_failure_blocks_reply(signed_frames, fake_transport, trust, fake_kem, fake_signatures, tmp_path):
    (tmp_path / "replay.sqlite3").write_bytes(b"invalid database")
    hello, auth = signed_frames
    fake_transport.sendall(encode(hello) + encode(auth))
    kem = Mock(wraps=fake_kem)
    with pytest.raises(ProtocolError, match="reservation failed"):
        exchange(Role.LOCKER, fake_transport, None, "L1", b"S" * 1632, trust, kem, fake_signatures)
    kem.decapsulate.assert_not_called()
    assert not fake_transport.buffer
