from dataclasses import replace
from struct import pack

import pytest

import kem
from contracts import Kind, ProtocolError, TrafficKeys, encode_id, frame, receive
from contracts.wire import MAX_PAYLOAD


def test_frames_survive_fragmentation_and_coalescing(fake_transport):
    first = frame(Kind.HELLO, b"abc")
    assert first.hex() == "010100000003616263"
    fake_transport.sendall(first + frame(Kind.RECORD, bytes(MAX_PAYLOAD)))
    assert receive(fake_transport, Kind.HELLO) == b"abc"
    assert receive(fake_transport, Kind.RECORD) == bytes(MAX_PAYLOAD)
    assert not fake_transport.buffer


@pytest.mark.parametrize("bad", [
    b"", b"\x01", frame(Kind.HELLO, b"abc")[:-1],
    pack(">BBI", 2, 1, 0), pack(">BBI", 1, 255, 0),
    frame(Kind.RECORD, b""), pack(">BBI", 1, 1, MAX_PAYLOAD + 1),
])
def test_reject_bad_frame(fake_transport, bad):
    fake_transport.sendall(bad)
    with pytest.raises(ProtocolError):
        receive(fake_transport, Kind.HELLO)


def test_send_limit():
    with pytest.raises(ProtocolError):
        frame(Kind.HELLO, bytes(MAX_PAYLOAD + 1))


@pytest.mark.parametrize("provider", ["fake_kem", "real_kem"])
def test_kem_contract(provider, fake_kem):
    adapter = fake_kem if provider == "fake_kem" else kem
    public, private = adapter.generate_key_pair()
    ciphertext, secret = adapter.encapsulate(public)
    assert tuple(map(len, (public, private, ciphertext, secret))) == (800, 1632, 768, 32)
    assert adapter.decapsulate(private, ciphertext) == secret
    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert adapter.decapsulate(private, changed) != secret
    with pytest.raises((kem.KemError, ProtocolError)):
        adapter.decapsulate(private, ciphertext[:-1])


def test_order_fixture(signed_order, fake_signatures):
    order, message, signature, verify = signed_order
    ids = (order.order_id, order.customer_id, order.locker_id, order.parcel_id)
    fields = b"".join(encode_id(item) for item in ids)
    assert message == b"G29/order/v1" + fields + pack(
        ">QQQ", order.counter, order.issued_at, order.expires_at
    )
    assert len(signature) == 512 and verify(message, signature)
    assert not verify(message + b"!", signature)
    assert not verify(message, b"")
    other, _ = fake_signatures.generate_key_pair()
    assert not fake_signatures.verify(other, message, signature)


def test_directional_keys(sessions):
    customer, locker = sessions
    assert customer.outbound == locker.inbound
    assert customer.inbound == locker.outbound
    assert customer.session_id == locker.session_id
    assert customer.outbound.encryption == b"A" * 16
    assert repr(customer.outbound.encryption) not in repr(customer)
    with pytest.raises(ProtocolError):
        replace(customer, confirmed=False)
    with pytest.raises(ProtocolError):
        replace(customer, session_id=b"")
    with pytest.raises(ProtocolError):
        replace(customer, inbound=customer.outbound)


@pytest.mark.parametrize("enc,mac", [(15, 32), (17, 32), (16, 31), (16, 33)])
def test_bad_keys(enc, mac):
    with pytest.raises(ProtocolError):
        TrafficKeys(bytes(enc), bytes(mac))


def test_mock_delivery(fake_channel):
    handle = fake_channel.seal(b"request")
    with pytest.raises(ProtocolError):
        fake_channel.open(handle + b"!")
    assert fake_channel.open(handle) == b"request"
    with pytest.raises(ProtocolError):
        fake_channel.open(handle)


def test_ids_use_utf8_byte_lengths():
    assert encode_id("א") == bytes.fromhex("02d790")
    assert encode_id("a" * 255) == b"\xff" + b"a" * 255
    for invalid in ("", "א" * 128, "\ud800", b"id"):
        with pytest.raises(ProtocolError):
            encode_id(invalid)
