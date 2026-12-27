# O-07 — Finished and session release

Use [handshake.establish_session](../../src/handshake/session.py) on a fresh
stream with a timeout. Pass the customer's ID and signing key on the phone,
or `None` and the locker KEM private key on the locker. Both roles also need
the configured locker ID, trust store, KEM and signature provider.

Both peers compute T = SHA-256(H || A || B) from complete frames. The
[key schedule](handshake-keys.md) supplies two separate 32-byte Finished keys.
Each 32-byte HMAC-SHA-256 tag proves possession of the corresponding key
for this transcript. The customer signature authenticates the customer to
the locker. The phone relies on the pinned locker KEM key and a valid L.

| Peer | Local condition for returning a session |
| --- | --- |
| Customer | Send F with HMAC(c2l/finished, `"customer" || T`), then verify L. |
| Locker | Verify F, then successfully send L with HMAC(l2c/finished, `"locker" || T || F`). |

L binds the complete F frame, including its six-byte header. Both peers use
[hmac.compare_digest](https://docs.python.org/3.12/library/hmac.html#hmac.compare_digest)
on fixed-size tags before accepting the incoming frame. The locker cannot tell
whether L arrived intact. The customer must verify it before sending records.

Only the returned `ConfirmedSession` supplies the application with identities,
role, session ID and directional traffic keys. Pending keys and the KEM secret
stay local to the handshake. Dropping Python references cannot guarantee memory
erasure. Construct the channel only after return. An early record where a
handshake frame is expected terminates the exchange. On `ProtocolError`,
discard the connection. The handshake closes sockets directly. The owner of
a transport without `close()` must close its underlying stream. A failed
Finished leaves the [nonce reservation](handshake-replay.md) in place.

## Verification

The [contract tests](../../tests/contracts/test_handshake_finished.py) run two
peers over a socket pair with test KEM and signature providers. They recompute
the tags from captured frames, check complementary traffic keys and exercise
altered and short tags, premature records in both directions, different
secrets, failed final writes, timeouts and provider errors.

On CPython 3.12, all 12 focused tests and all 392 repository tests passed.

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q tests/contracts/test_handshake_finished.py
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```
