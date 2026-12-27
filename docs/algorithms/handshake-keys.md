# O-06 — Handshake key derivation

After H, A and B, each peer calls [derive_keys](../../src/handshake/keys.py)
with its own pending exchange. The [v1 handshake](../protocol.md#handshake)
defines the byte layout. Both sides use the same nonce order, even though
they send in opposite directions.

1. Extract a 32-byte pseudorandom key from the 32-byte ML-KEM secret Z
   using HMAC-SHA-256 with the two 32-byte nonces Na || Nb as salt.
2. Expand independently for each label. The context is the ASCII prefix
   `G29/v1/`, the label and SHA-256 of the exact H, A and B frames.
   Each output fits in one SHA-256 block, so the counter is always 0x01.
   Only the encryption keys need truncation.
3. Both peers derive the same public 32-byte session ID. Each direction gets
   a 16-byte Noekeon key, a 32-byte record MAC key and a 32-byte Finished key.
   The phone sends with c2l and receives with l2c. The locker reverses that
   mapping. Labels keep the public ID and each key purpose distinct.

The result is pending. A peer can derive keys even when its secret differs
from the other peer's. O-07 must check Finished before releasing traffic
keys to the application and discard the secret and Finished keys afterward.

The implementation uses CPython 3.12.16 [hmac.digest](https://docs.python.org/3.12/library/hmac.html#hmac.digest)
under the [PSF license](https://docs.python.org/3.12/license.html).
[HKDF tests](../../tests/unit/test_handshake_keys.py) check the extract
result and first 32 of 42 output bytes from [RFC 5869 A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1).
Independent OpenSSL 4.1.1 HKDF vectors use consecutive byte values 0 through
127 split equally into Z, Na, Nb and transcript hash. They check all seven
outputs, including direction and label spelling. Other checks cover invalid
sizes and types, an aborted handshake, transcript changes and key redaction.
The [duplex exchange tests](../../tests/contracts/test_handshake_exchange.py)
use a mock KEM with mock and real signatures and check both peers before Finished.

On CPython 3.12.16 with the README environment, the full suite passed 380 tests.

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```
