"""O-08 order bytes, courier trust and the locker callbacks."""

from dataclasses import replace
from unittest.mock import Mock

import pytest

import signatures
from contracts import ProtocolError, TrustStore
from pickup import LockerAuthorizer, PickupService, Refusal, State
from signatures.courier import courier_verifier, encode_order, sign_order
from tests.fixtures.courier import signed_courier_order


@pytest.fixture
def courier_order(signed_order):
    return signed_courier_order(signed_order[0])


def test_shared_order_vector(signed_order, courier_order):
    order, message, signature, verify = courier_order
    assert message == signed_order[1]
    assert len(signature) == 512
    assert verify(message, signature)
    assert not verify(message, signed_order[2])
    assert not verify(message, signature[:-1])
    assert not verify(message, None)
    assert not verify(message, bytes([signature[0] ^ 1]) + signature[1:])


def test_encoding_counts_utf8_bytes_and_uses_unsigned_big_endian(signed_order):
    order = replace(signed_order[0], parcel_id="é", counter=2**64 - 1, issued_at=0)
    assert encode_order(order) == (
        b"G29/order/v1\x02O1\x05alice\x02L1\x02\xc3\xa9"
        + b"\xff" * 8 + bytes(8) + bytes.fromhex("0000000065554280")
    )


@pytest.mark.parametrize("change", [
    {"order_id": ""}, {"customer_id": "é" * 128}, {"counter": -1},
    {"issued_at": True}, {"expires_at": 2**64},
])
def test_invalid_fields_fail_encoding(signed_order, change):
    with pytest.raises(ProtocolError):
        encode_order(replace(signed_order[0], **change))


def test_signature_binds_every_immutable_field(courier_order):
    order, _, signature, verify = courier_order
    for field in ("order_id", "customer_id", "locker_id", "parcel_id", "counter", "issued_at", "expires_at"):
        value = getattr(order, field)
        changed = replace(order, **{field: value + ("x" if isinstance(value, str) else 1)})
        assert not verify(encode_order(changed), signature), field


def test_pinned_courier_key_and_order_domain(signed_order):
    order, message, _, _ = signed_order
    public, private = signatures.generate_key_pair()
    customer, customer_private = signatures.generate_key_pair()
    trusted = Mock(spec=TrustStore)
    trusted.courier_public.return_value = public
    verify = courier_verifier(trusted)
    trusted.courier_public.return_value = customer
    assert verify(message, sign_order(private, order))
    assert not verify(message, signatures.sign(customer_private, message))
    handshake = b"G29/customer/v1" + message
    assert not verify(handshake, signatures.sign(private, handshake))
    trusted.courier_public.assert_called_once_with()
    trusted.customer_public.assert_not_called()


@pytest.mark.parametrize("key", [None, b"", bytes(256)])
def test_invalid_courier_key_stops_setup(key):
    trusted = Mock(spec=TrustStore)
    trusted.courier_public.return_value = key
    with pytest.raises(ProtocolError):
        courier_verifier(trusted)


def test_locker_rebuilds_order_after_failed_attempt(tmp_path, sessions):
    pickups = PickupService(tmp_path / "locker.db", lambda: 1_700_000_000)
    seed = bytes(range(20))
    order, pin = pickups.issue_pickup("O1", "alice", "L1", "P1", seed)
    _, _, signature, verify = signed_courier_order(order)
    opened = []
    locker = LockerAuthorizer("L1", pickups, encode_order, verify, lambda _: seed, opened.append)
    authorize = locker.authorize
    session = sessions[1]
    assert authorize(session, "O1", bytes(512), pin).reason is Refusal.BAD_SIGNATURE
    assert pickups.get_order("O1").failed_attempts == 0
    wrong_pin = "111111" if pin == "000000" else "000000"
    assert not authorize(session, "O1", signature, wrong_pin).opened
    assert pickups.get_order("O1").failed_attempts == 1
    assert opened == []
    assert authorize(session, "O1", signature, pin).opened
    assert pickups.get_order("O1").state is State.CONSUMED
    assert not authorize(session, "O1", signature, pin).opened
    assert opened == ["O1"]
