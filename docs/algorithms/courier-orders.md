# O-08 · Courier pickup orders

The courier authorizes one stored order offline. The locker can verify that
authorization using only its pinned public key and the order from its database.
The [order adapter](../../src/signatures/courier.py) follows the
[v1 pickup layout](../protocol.md#pickup-and-persistence).

## Issuer and locker

1. During trusted setup, call `signatures.generate_key_pair()` separately for
   the courier and each customer. Keep the courier private key at the issuer.
   Install its public key as the locker's `TrustStore.courier_public()`.
   Both keys are 256 bytes each. Setup is responsible for keeping roles distinct.
2. At issuance, call `sign_order(courier_private, order)`. The encoder prefixes
   `G29/order/v1`, length-prefixes the UTF-8 order, customer, locker and parcel
   IDs, then appends the counter, issuance and expiry as unsigned big-endian
   64-bit integers. [Classic ElGamal with SHA-256](elgamal.md) uses a fresh
   signing nonce and returns a 512-byte signature. Deliver the order ID and
   signature offline to the phone. Deliver the PIN separately.
3. At locker setup, pass `encode_order=encode_order` and
   `verify_courier=courier_verifier(trusted)` to `LockerAuthorizer`. The factory
   reads the courier key once. An invalid key stops setup. Rebuild the verifier
   after a trusted key update. The locker encodes its stored order and calls
   the verifier with those bytes and the supplied signature.

**Why can the same signature survive a wrong PIN?** Failed attempts and usage
state change locally. Signing them would invalidate the order on the first
failed attempt. The signature binds the counter and validity interval, while
the pickup service enforces the clock, PIN, attempt limit and single use.
The customer handshake uses its own key and prefix. A confirmed session
identifies the customer, and the courier signature authorizes the pickup.

## Din's test fixture

Use the shared `signed_order` fixture for a fixed byte vector and fake verifier.
For a real signature on that order or any issued test pickup, use the
[test helper](../../tests/fixtures/courier.py) from pytest.

```python
from tests.fixtures.courier import signed_courier_order

order, message, signature, verify_courier = signed_courier_order(signed_order[0])
assert message == signed_order[1]
assert verify_courier(message, signature)
```

Each call generates a fresh test key pair. Keep the returned verifier with
its signature. The [contract tests](../../tests/contracts/test_courier_orders.py)
check the shared bytes, UTF-8 and integer boundaries, changes to all seven
fields, customer keys, wrong domain, missing or damaged signatures and invalid
trust entries. A locker test exercises rejection before PIN counting, a failed
PIN, successful redemption and denial of reuse with a fixture session.

| Command from the repository root | Result |
| --- | --- |
| `.venv/bin/python -m pytest -q tests/contracts/test_courier_orders.py` | 13 passed |
| `OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q` | 405 passed |
