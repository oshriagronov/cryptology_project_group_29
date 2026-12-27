# O-04 · Handshake messages and connection state

The [v1 handshake](../protocol.md#handshake) has five frames. The phone sends
two consecutive frames before waiting for a response. A connection has one
[HandshakeState](../../src/handshake/state.py) per endpoint, bound to its local
role and transport. Create new instances and new messages on every retry.

| Frame | Customer action | Locker action | Payload bytes |
| --- | --- | --- | ---: |
| H | Send Hello | Read IDs and Na | 36–544 |
| A | Send CustomerAuth | Read ciphertext and signature | 1,280 |
| B | Read Nb | Send LockerNonce | 32 |
| F | Send CustomerFinished | Read customer tag | 32 |
| L | Read locker tag | Send LockerFinished | 32 |

## Follow H through the code

Constructing `Hello("C1", "L1")` draws Na from `secrets.token_bytes(32)`.
Constructing `LockerNonce()` draws Nb independently. Incoming messages use the
received bytes. Each ID uses the length of its UTF-8 encoding. For this example
the [encoder](../../src/handshake/messages.py) produces the following prefix,
followed by the 32 bytes of Na.

```text
01 01 00000026   02 4331   02 4c31
v1 H  38 bytes   2  C1     2  L1
```

The [shared reader](../../src/contracts/wire.py) checks version, expected kind
and length, collecting fragmented reads. The decoder checks exact field sizes
and strict UTF-8. The state machine restores the validated six-byte header with
`frame` so the locker records exactly the H bytes the phone sent.

## When can a peer advance?

- **Send.** Only the designated sender can send the next kind. A successful
  `sendall` records the frame. A failed write ends the exchange, even on L.
- **Receive.** A successful `receive()` returns a parsed message and holds its
  frame pending. The caller checks the message, then calls `accept()` once on
  success or `abort()` on failure. For example, the locker can read A and use
  its ciphertext for signature verification while B remains blocked.
- **Abort.** Invalid ordering, malformed frames and transport errors clear the
  stored frames and permanently stop the exchange. The connection owner handles
  stream closure and secret disposal. The shared transport exposes sendall and recv.
- **Finish.** `complete` describes the five message steps only. The locker reaches
  it after sending L, the phone after accepting L. O-05 through O-07 supply
  peer authentication, key derivation and Finished checks before releasing a
  ConfirmedSession. O-09 owns persistent replay reservations between connections.

## Which bytes do we keep?

| Accessor | Result | First available |
| --- | --- | --- |
| `customer_signed_bytes(C)` | `"G29/customer/v1" \|\| H \|\| C` with the raw 768-byte ciphertext | After H |
| `transcript_hash` | SHA-256 over the complete H, A and B frames in order | After B |
| `customer_finished_frame` | Complete F, including the header, for the locker tag | After F |

Only sent or accepted frames count. Reading an unavailable input aborts the
exchange. T stays fixed after B so both Finished calculations use the same hash.

## Verification

Run from the repository root under CPython 3.12 with the [development setup](../../README.md#development-setup).

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q tests/unit/test_handshake_messages.py tests/contracts/test_handshake_state.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```

The focused run passed 52 tests. The full suite passed 268 tests.
[Codec tests](../../tests/unit/test_handshake_messages.py) compare all five frames
to independently written bytes, check fresh RNG calls, exercise UTF-8 limits
and reject malformed fields. [State tests](../../tests/contracts/test_handshake_state.py)
use the shared fragmenting transport with fixed test payloads. They check both
roles against an independent transcript calculation, rejected transitions,
pending messages, premature records, timeouts and a failed final send.
The fixture tags and signature exercise sequencing only.
