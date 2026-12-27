"""Offline order signing and the locker's pinned courier verifier."""

from collections.abc import Callable

from contracts import Order, ProtocolError, TrustStore, encode_id

from . import _valid_public_key, sign, verify

DOMAIN = b"G29/order/v1"


def encode_order(order: Order) -> bytes:
    """Encode only the immutable v1 pickup fields, in protocol order."""
    ids = (order.order_id, order.customer_id, order.locker_id, order.parcel_id)
    numbers = (order.counter, order.issued_at, order.expires_at)
    for value in numbers:
        if type(value) is not int or not 0 <= value < 2**64:
            raise ProtocolError("expected an unsigned 64-bit order field")
    return DOMAIN + b"".join(map(encode_id, ids)) + b"".join(
        value.to_bytes(8, "big") for value in numbers
    )


def sign_order(courier_private: bytes, order: Order) -> bytes:
    """Issue a detached signature with the courier's separately provisioned key."""
    return sign(courier_private, encode_order(order))


def courier_verifier(trusted: TrustStore) -> Callable[[bytes, bytes], bool]:
    """Pin the offline courier key once when constructing the locker authorizer."""
    public_key = trusted.courier_public()
    if not _valid_public_key(public_key):
        raise ProtocolError("invalid courier public key")

    def verify_courier(message: bytes, signature: bytes) -> bool:
        return (
            isinstance(message, bytes)
            and message.startswith(DOMAIN)
            and verify(public_key, message, signature)
        )

    return verify_courier
