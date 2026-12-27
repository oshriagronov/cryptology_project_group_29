"""Exercise the real signature adapter with the shared order bytes."""

import signatures


def test_courier_signature_on_order_fixture(signed_order):
    _, message, _, _ = signed_order
    public, private = signatures.generate_key_pair()
    signature = signatures.sign(private, message)
    assert len(signature) == 512
    assert signatures.verify(public, message, signature)
    assert not signatures.verify(public, message[:-1] + b"\x81", signature)
