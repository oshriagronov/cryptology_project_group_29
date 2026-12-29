# O-11 · Handshake and digital signatures

The phone signs its choice of locker and KEM ciphertext. The locker verifies
the customer, then both peers prove they derived keys from the same exchange.
A separate courier signature authenticates the stored pickup order. The
[protocol](../protocol.md) defines the exact wire format.

## Calling the API

Run one blocking [establish_session](../../src/handshake/session.py) call per
peer on opposite ends of a fresh stream. Set a timeout first. Each stream
implements `sendall(data)` and `recv(size)`. Each process supplies its own [injected providers](../../src/contracts/__init__.py).

```python
from contracts import Role
import handshake
import signatures

# Phone
customer = handshake.establish_session(
    Role.CUSTOMER, phone_stream, customer_id, locker_id,
    customer_signing_key, phone_trust, kem, signatures,
)

# Locker
locker = handshake.establish_session(
    Role.LOCKER, locker_stream, None, locker_id,
    locker_kem_private_key, locker_trust, kem, signatures,
)
```

The phone calls `phone_trust.locker_public(locker_id)` for the pinned KEM key.
The locker checks its configured ID and calls `locker_trust.customer_public(customer_id)`
using the ID from Hello. Unknown IDs must fail. The injected KEM returns
`(ciphertext, secret)` from `encapsulate(public_key)` and the secret from
`decapsulate(private_key, ciphertext)`.

On success, pass the returned `ConfirmedSession` to one channel for that
connection. It contains the authenticated IDs, local role, session ID,
`confirmed=True` and two sets of traffic keys. The phone's `outbound` matches
the locker's `inbound` and vice versa. Finished keys stay inside the handshake.

On `ProtocolError("handshake failed")`, discard the connection. The handshake
attempts to close transports that expose `close()`. The connection owner must
ensure cleanup. Retry on a fresh stream with new nonces and encapsulation.

## What each peer checks

The phone generates Na and the locker generates Nb with a cryptographic RNG.

```mermaid
sequenceDiagram
    participant P as Customer phone
    participant L as Locker
    P->>L: H · customer ID, locker ID, Na
    Note over P: Encapsulate to pinned locker key, obtaining C and Z
    P->>L: A · C and customer signature
    Note over L: Check IDs and signature, reserve Na, decapsulate C
    L->>P: B · Nb
    Note over P,L: Hash H, A, B and derive directional keys
    P->>L: F · customer Finished
    Note over L: Verify F
    L->>P: L · locker Finished
    Note over L: Release session after successful write
    Note over P: Release session after verifying L
```

The [state machine](handshake-state.md) accepts each frame once in this order.
H, A, B and F below include their six-byte headers. Concatenation uses `||`.

1. **Authenticate the customer.** The signature covers `"G29/customer/v1" || H || C`.
   This binds both IDs, the fresh customer nonce and the ciphertext. Nb arrives
   later. The [locker](handshake-exchange.md) commits `(customer_id, Na)` to
   [SQLite](handshake-replay.md) before decapsulation. A later failure still
   consumes that nonce. Keep the database for the customer key's lifetime.
2. **Derive keys.** [ML-KEM-512](ml-kem-512.md) supplies the shared secret Z.
   Both peers compute `T = SHA-256(H || A || B)`. [HKDF-SHA-256](handshake-keys.md)
   extracts a pseudorandom key from Z with salt `Na || Nb`. Each expansion uses
   `"G29/v1/" || label || T` so the purpose, direction and transcript determine
   which output the peer gets.
3. **Confirm possession.** [Finished](handshake-finished.md) uses HMAC-SHA-256
   with a separate key per direction. F authenticates `"customer" || T` and L
   authenticates `"locker" || T || F`. The locker checks F before sending L.
   If L changes in transit after a successful write, the locker has already
   returned locally but the phone rejects the session and sends no order.

## Parameters and implementation sources

All sizes below are bytes. The [ElGamal adapter](elgamal.md) and
[key schedule](../../src/handshake/keys.py) use CPython 3.12.16
(`secrets`, `hashlib`, `hmac`, [PSF License v2](https://docs.python.org/3.12/license.html)).
The adapter follows [HAC 11.63–11.64](https://cacr.uwaterloo.ca/hac/about/chap11.pdf#page=31).
The schedule implements [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
with one expansion block per label.

| Component | v1 parameters |
| --- | --- |
| Classic ElGamal | 2048-bit [RFC 3526 §3 prime](https://www.rfc-editor.org/rfc/rfc3526#section-3), g = p−2, SHA-256. Public and private keys each 256, signature 512. |
| ML-KEM-512 interface | Public key 800, private key 1,632, ciphertext C 768, secret Z 32. |
| Freshness and transcript | Na and Nb each 32, digest T 32, public `sid` output 32. |
| Each of `c2l` and `l2c` | `/enc` 16 for Noekeon/OFB, `/mac` 32 for records, `/finished` 32 for confirmation. Each Finished tag is 32. |

The simulator uses a static locker KEM key, so it lacks forward secrecy.
ElGamal is classical and Python integer operations have no constant-time guarantee.

## Signing customer messages and courier orders

Call `signatures.generate_key_pair()` separately for each signer. It returns
`(public_key, private_key)`. For message bytes, `signatures.sign(private_key, message)`
returns a detached signature. The signer hashes the message and uses a fresh
secret signing value to produce two integers. The verifier checks their
algebraic relation to the digest and public key.
`signatures.verify(public_key, message, signature)` returns a boolean and
rejects missing or malformed signatures. See the [worked equations](elgamal.md#walk-through-one-signature).

Use [signatures.courier](courier-orders.md) for the separate order domain.
The offline issuer calls `sign_order(courier_private, order)`. The locker builds
`verify_courier = courier_verifier(trusted)` once with its pinned courier key.
Call `verify_courier(encode_order(stored_order), signature)` before checking the
PIN. The encoding binds the order, customer, locker and parcel IDs, counter,
issue time and expiry. Pickup authorization owns expiry and single use.

## Reproducing the results

Follow the [development setup](../../README.md#development-setup) and run
these commands from the repository root. The focused suite uses a test KEM
and local transports. The full suite also needs the native library.

```sh
.venv/bin/python -m pytest -q tests/unit/test_handshake_*.py tests/unit/test_signatures.py tests/contracts/test_handshake_*.py tests/contracts/test_elgamal_adapter.py tests/contracts/test_courier_orders.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```

On CPython 3.12.16 at base revision `195d150`, **166 focused tests passed**
and **427 repository tests passed**. The [test cases](../test-results/handshake.md)
cover complementary keys, tampering, invalid states, replay and mismatched
secrets. The focused run includes [courier contracts](../../tests/contracts/test_courier_orders.py).
Real KEM integration belongs to I-01.
