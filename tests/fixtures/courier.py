"""Test-only handoff for pickup tests using the real courier adapter."""

from unittest.mock import Mock

import signatures
from contracts import TrustStore
from signatures.courier import courier_verifier, encode_order, sign_order


def signed_courier_order(order):
    """Return the signed_order tuple for any test order, with a fresh courier key."""
    public, private = signatures.generate_key_pair()
    trusted = Mock(spec=TrustStore)
    trusted.courier_public.return_value = public
    return order, encode_order(order), sign_order(private, order), courier_verifier(trusted)
