# O-09 · Handshake replay protection

A recorded H and A still carry a valid signature. The locker therefore
[verifies the signature](../../src/handshake/exchange.py) first, then
[reserves](../../src/handshake/replay.py) the exact customer ID and 32-byte
Na before decapsulation or sending B. Forged signatures cannot consume a
customer's nonce. Once committed, the reservation survives a failed Finished
or a disconnect. Retry with fresh Na and a new encapsulation.

Each attempt opens its own Python 3.12 SQLite connection. `BEGIN IMMEDIATE`
serializes writers during table creation and insertion. The composite primary
key permits one insert per pair, even when two connections race. A duplicate,
lock timeout or storage error aborts the exchange. The session API closes
the stream when possible and returns a generic `ProtocolError`.

The simulator uses one source tree per locker and creates
`.secrets/handshake-replay.sqlite3` under the repository root on first use.
Keep this file with the locker state for the lifetime of the trusted customer
keys. Deleting it, restoring an older copy or switching to a fresh checkout
loses replay history. The table grows by one row per accepted reservation.

Within each connection, the [state machine](handshake-state.md) accepts only
the expected sender and frame kind. The decoder checks exact field lengths
and ID encoding. An early record, repeated step or malformed payload aborts
the handshake before the receiver can release keys.

## Verification

Run from the repository root using the [development setup](../../README.md#development-setup).

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q tests/unit/test_handshake_replay.py tests/contracts/test_handshake_exchange.py tests/contracts/test_handshake_finished.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```

All 47 focused cases and all 421 repository tests passed. A child process
committed a nonce and exited before the parent rejected its reuse. Four
concurrent attempts produced one successful reservation and three duplicate
errors. The mock peers completed a valid handshake, then the locker rejected
the captured customer frames before decapsulation or reply. Tests also covered
an invalid signature followed by a valid retry, a changed ciphertext signed
with the same Na, an unreadable database, trailing bytes, out-of-order frames
and early records. Tests use temporary databases.
