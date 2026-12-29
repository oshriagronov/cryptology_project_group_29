"""HKDF reference values and the exact protocol v1 labels."""

from dataclasses import replace
from unittest.mock import Mock

import pytest

from contracts import ProtocolError, Role
from handshake import HandshakeState, Hello, LockerNonce
from handshake.exchange import PendingExchange
from handshake.keys import _expand, _extract, derive_keys


def test_rfc5869_appendix_a1_first_block():
    prk = _extract(bytes(range(13)), b"\x0b" * 22)
    assert prk.hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    block = _expand(prk, bytes(range(0xf0, 0xfa)), 32)
    assert block.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"


@pytest.mark.parametrize("length", [0, 33])
def test_expand_rejects_unsupported_lengths(length):
    with pytest.raises(ProtocolError):
        _expand(bytes(32), b"info", length)


@pytest.fixture
def pending():
    state = Mock(spec=HandshakeState, role=Role.CUSTOMER, transcript_hash=bytes(range(96, 128)))
    hello = Hello("alice", "L1", bytes(range(32, 64)))
    return PendingExchange(state, hello, LockerNonce(bytes(range(64, 96))), bytes(range(32)))


def test_v1_openssl_vectors(pending):
    keys = derive_keys(pending)
    assert keys.session_id.hex() == "7eb68e154d409fb6a7c17341c8b41d856667b324ef9cde473db71dc3fbf4c9e6"
    assert keys.outbound.encryption.hex() == "4458a88ccaba2af1b578cdb9ad109e68"
    assert keys.outbound.mac.hex() == "eace8b9b8b95ecb1cd65ff4940ec0543dd51be22a76600c4159daeefdb258662"
    assert keys.outbound_finished.hex() == "e21cc021baa22967873df5f8be68d8683d1413b1420d543339ca38431d05d0f9"
    assert keys.inbound.encryption.hex() == "3a2edfb57ae923a478357a0fca3398f6"
    assert keys.inbound.mac.hex() == "5c9c29147bdad905810fc1ff5c2814d918711856db14701ded9daa01dcff0a64"
    assert keys.inbound_finished.hex() == "a344e658be232dd8cbd9ca1bdc8e4215393059a2168b689fccd3c3301c8eb3ef"
    for value in (
        keys.outbound.encryption, keys.outbound.mac, keys.outbound_finished,
        keys.inbound.encryption, keys.inbound.mac, keys.inbound_finished,
    ):
        assert repr(value) not in repr(keys)


@pytest.mark.parametrize("field", ["secret", "na", "nb", "transcript"])
@pytest.mark.parametrize("value", [bytes(31), bytes(33), bytearray(32)])
def test_invalid_inputs(pending, field, value):
    if field == "secret":
        pending = replace(pending, secret=value)
    elif field == "na":
        pending = replace(pending, hello=Hello("alice", "L1", value))
    elif field == "nb":
        pending = replace(pending, nonce=LockerNonce(value))
    else:
        pending.state.transcript_hash = value
    with pytest.raises(ProtocolError):
        derive_keys(pending)


def test_transcript_change_affects_both_directions(pending):
    original = derive_keys(pending)
    pending.state.transcript_hash = bytes(32)
    changed = derive_keys(pending)
    assert original.session_id != changed.session_id
    assert original.outbound != changed.outbound
    assert original.inbound != changed.inbound
    assert original.outbound_finished != changed.outbound_finished
    assert original.inbound_finished != changed.inbound_finished


def test_aborted_exchange_has_no_transcript(pending):
    state = HandshakeState(Role.CUSTOMER, Mock())
    state.abort()
    with pytest.raises(ProtocolError):
        derive_keys(replace(pending, state=state))
