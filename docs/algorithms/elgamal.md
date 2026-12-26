# O-03 · Classic ElGamal signatures

Pass `import signatures` as the [Signatures adapter](../../src/contracts/__init__.py).
The [implementation](../../src/signatures/__init__.py) follows the
[Handbook of Applied Cryptography, algorithms 11.63 and 11.64](https://cacr.uwaterloo.ca/hac/about/chap11.pdf#page=31)
using CPython 3.12.16 ([PSF License v2](https://docs.python.org/3.12/license.html)).
The [v1 protocol](../protocol.md#trust-and-key-provisioning) uses the 2048-bit
prime p from [RFC 3526 §3](https://www.rfc-editor.org/rfc/rfc3526#section-3)
with g = p−2 and q = (p−1)/2. The module checks the generator at import.
Python integer arithmetic has no constant-time guarantee in this simulator.

## Walk through one signature

1. **Provision keys.** Call `generate_key_pair()` separately for the customer and
   courier. It samples a private x in 1..p−2 excluding q and returns public
   y = g^x mod p first, then x. Both are unsigned 256-byte big-endian values.
   Install y in the locker through trusted offline setup. Keep x with its owner.
2. **Sign bytes.** The caller builds the complete message, including
   `G29/customer/v1` for the handshake or `G29/order/v1` for the order.
   `sign(private_key, message)` interprets SHA-256 of those bytes as a big-endian
   integer h. Each attempt draws a fresh secret k with [secrets](https://docs.python.org/3.12/library/secrets.html).
   The coprimality check ensures k has an inverse modulo p−1. Compute
   r = g^k mod p and s = (h − x·r)·k⁻¹ mod (p−1). Retry if s is zero.
   Return r followed by s, each padded to 256 bytes. Invalid private keys
   raise ValueError. A message of the wrong type raises TypeError.
3. **Verify locally.** `verify(public_key, message, signature)` takes the
   provisioned y, checks sizes and ranges, and returns False on malformed
   inputs. It checks g^h ≡ y^r · r^s (mod p). Substituting y and r gives
   g^(x·r + k·s). The signing equation makes the exponent equal to h modulo
   p−1, which explains why the verifier can check the message using public data.

The customer signature authenticates the handshake bytes. The courier signature
authorizes the order. Both depend on the caller choosing the correct trusted
key and supplying the exact bytes for that purpose. The signing value k stays
private and is independent of the public handshake nonces.

## Verification

Run from the repository root with the [development environment](../../README.md#development-setup).

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q tests/unit/test_signatures.py tests/contracts/test_elgamal_adapter.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```

The focused run passed 30 tests and the full suite passed 216 tests.
[Unit tests](../../tests/unit/test_signatures.py) reproduce HAC Example 11.65
with its tiny group and identity hash in an isolated test. A separate v1 check
uses the SHA-256 digest of `abc` and fixed test draws to check exact bytes.
Other cases cover fresh randomness, retries, changes to either signature half,
domain changes, wrong keys and invalid encodings. The [contract test](../../tests/contracts/test_elgamal_adapter.py)
uses the shared order bytes with a real key pair. Handshake and pickup integration
are separate roadmap tasks.
