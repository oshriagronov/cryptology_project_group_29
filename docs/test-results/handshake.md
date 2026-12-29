# O-10 independent handshake and signature tests

The peers use a test-only KEM and a temporary SQLite replay database. The
transport tests use a local socket pair with intercepted writes and a fragmented
in-memory stream for replay. They require neither the record layer nor a live
locker.

| Case | Expected result |
| --- | --- |
| Valid ElGamal signature and both Finished tags | Both roles confirm the same session ID. Each outbound key pair matches the other role's inbound pair. |
| Changed customer nonce or KEM ciphertext, missing or forged signature | Both peers fail before the locker decapsulates or sends its nonce. |
| Unexpected frame or early record | The receiver aborts at the invalid step. |
| Replay of a completed customer's frames | The locker rejects the reserved nonce before decapsulation. |
| Different KEM secrets, invalid customer Finished or a previous connection's customer Finished | Neither peer confirms. The locker sends no Finished. |
| Altered locker Finished after a successful write | The customer rejects the session. The locker has already confirmed locally. |

The [wire unit test](../../tests/unit/test_handshake_messages.py) checks the
signature input against independently assembled bytes. The [peer tests](../../tests/contracts/test_handshake_finished.py)
use real ElGamal for the signed exchange and test doubles for isolated failure
cases. The deterministic KEM repeats its secret across connections, so replaying
an old Finished exercises the binding to the new transcript.

## Verification

From the repository root, the first command passed 166 tests, including the
courier contracts. The second passed all 427 repository tests with the local
native library installed.

```sh
.venv/bin/python -m pytest -q tests/unit/test_handshake_*.py tests/unit/test_signatures.py tests/contracts/test_handshake_*.py tests/contracts/test_elgamal_adapter.py tests/contracts/test_courier_orders.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```
