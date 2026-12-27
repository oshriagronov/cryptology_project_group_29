# O-05 · Customer authentication and KEM exchange

[exchange](../../src/handshake/exchange.py) runs the first three
[protocol frames](../protocol.md#handshake) on a fresh stream. Each endpoint
calls it once, with its own private key and injected trust, KEM and signature
providers. The phone supplies its customer ID. The locker passes `None`.

1. The phone looks up the configured locker's pinned 800-byte ML-KEM-512 key
   and sends H with both IDs and fresh Na. Encapsulation yields a 768-byte
   ciphertext C and a 32-byte shared secret Z.
2. The phone signs `"G29/customer/v1" || H || C` with its 256-byte ElGamal
   private key. H includes the frame header. C is raw. The phone sends A
   containing C and the 512-byte signature.
3. The locker checks its own ID and looks up the customer's 256-byte verification
   key locally. It verifies the signature while A is pending. Only then does it
   decapsulate C with its 1,632-byte private key and send B with fresh Nb.
   Both nonces are 32 bytes. B comes too late for the customer signature,
   so Finished must bind it through the transcript hash.

Each peer keeps a connection-local `PendingExchange` with H, B, Z and the
[state machine](handshake-state.md) holding the framed transcript. O-06 uses
Na, Nb, Z and SHA-256(H || A || B) for key derivation. The phone still needs
the locker Finished in O-07 to prove possession of the pinned key's counterpart.
O-09 must reserve the verified customer ID and Na across connections before B.
Application traffic stays blocked until confirmation. On failure the exchange
aborts and raises `ProtocolError`. The connection owner closes the stream and
discards pending material.

## Verification

From the repository root with the [development environment](../../README.md#development-setup):

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q tests/contracts/test_handshake_exchange.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```

The [19 exchange cases](../../tests/contracts/test_handshake_exchange.py) passed.
Both roles agreed on Z and the transcript over a local socket pair with the
fixture KEM and either mock or real ElGamal signatures. Fragmented reads checked
the exact signed bytes. Wrong IDs, wrong keys, changed Na or C, and missing or
forged signatures caused zero decapsulations and zero locker writes. Provider
errors, malformed secrets and invalid replies also failed closed. The full
suite passed 362 tests. Real ML-KEM interoperability with these peers remains
an integration check.
