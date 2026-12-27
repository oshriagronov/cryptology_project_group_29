"""Classic ElGamal arithmetic, v1 encoding and adapter failure behavior."""

from unittest.mock import patch

import pytest

import signatures
from contracts import Signatures
from signatures import G, P, Q


def field(value):
    return value.to_bytes(256, "big")


def test_handbook_example_11_65(monkeypatch):
    # The textbook uses a tiny group and an identity hash. Only this test uses them.
    monkeypatch.setattr(signatures, "P", 2357)
    monkeypatch.setattr(signatures, "G", 2)
    monkeypatch.setattr(signatures, "_digest", lambda message: int.from_bytes(message, "big"))
    message = field(1463)
    expected = field(1490) + field(1777)
    with patch("signatures.secrets.randbelow", return_value=1529 - 1):
        assert signatures.sign(field(1751), message) == expected
    assert signatures.verify(field(1185), message, expected)


def test_v1_known_answer_and_retries():
    # x=2 gives y=4. k=1 gives r=p-2 and s=(SHA256("abc")+2) mod (p-1).
    digest = 0xBA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD
    assert P.bit_length() == 2048
    with patch("signatures.secrets.randbelow", side_effect=[Q - 1, 1, 1, 0]) as draw:
        public, private = signatures.generate_key_pair()
        assert (public, private) == (field(4), field(2))
        signature = signatures.sign(private, b"abc")
        assert [call.args for call in draw.call_args_list] == [(P - 2,)] * 4
    assert signature == field(P - 2) + field(digest + 2)
    assert signatures.verify(public, b"abc", signature)


def test_zero_s_retries_with_new_nonce():
    # With x=1 and k=1 the first r equals the synthetic digest.
    with patch("signatures._digest", return_value=G), patch(
        "signatures.secrets.randbelow", side_effect=[0, 2]
    ):
        signature = signatures.sign(field(1), b"test")
        assert signature[:256] == field(pow(G, 3, P))
        assert signatures.verify(field(G), b"test", signature)


def test_adapter_signs_exact_message_with_fresh_randomness():
    adapter: Signatures = signatures
    public, private = adapter.generate_key_pair()
    assert len(public) == len(private) == 256
    assert public == field(pow(G, int.from_bytes(private, "big"), P))
    payload = bytes(range(256))
    message = b"G29/customer/v1" + payload
    first = adapter.sign(private, message)
    second = adapter.sign(private, message)
    assert len(first) == len(second) == 512
    assert first[:256] != second[:256]
    assert adapter.verify(public, message, first)
    assert adapter.verify(public, message, second)
    assert not adapter.verify(public, b"G29/order/v1" + payload, first)
    other, _ = adapter.generate_key_pair()
    assert not adapter.verify(other, message, first)
    for offset in (0, 256):
        changed = bytearray(first)
        changed[offset] ^= 1
        assert not adapter.verify(public, message, bytes(changed))


@pytest.mark.parametrize(
    "key", [None, b"", bytes(255), bytes(257), field(0), field(Q), field(P - 1), field(P)]
)
def test_invalid_private_key(key):
    with pytest.raises(ValueError):
        signatures.sign(key, b"test")


@pytest.mark.parametrize(
    "key", [None, b"", bytes(255), bytes(257), field(0), field(1), field(P - 1), field(P)]
)
def test_invalid_public_key(key):
    assert not signatures.verify(key, b"test", field(2) + field(3))


@pytest.mark.parametrize(
    "signature",
    [
        None, b"", bytes(511), bytes(513),
        field(0) + field(1), field(P) + field(1),
        field(1) + field(0), field(1) + field(P - 1),
    ],
)
def test_invalid_signature(signature):
    assert not signatures.verify(field(G), b"test", signature)


def test_message_must_be_bytes():
    with pytest.raises(TypeError):
        signatures.sign(field(1), "test")
    assert not signatures.verify(field(G), "test", field(2) + field(3))
