# HOTP and pickup state (Din, D-05 to D-07)

Status: implemented in `src/pickup/`. The order fields and the way seeds and PINs are delivered still need team confirmation (G-04). Courier signature, session checks and opening are D-08 and not implemented yet.

## What it does

HOTP (RFC 4226) turns a secret **seed** and a **counter** into a short PIN:

1. Compute HMAC-SHA-1 of the counter (8 bytes, big-endian), with the seed as the key.
2. The last 4 bits of the 20-byte result choose an offset. Take 4 bytes from there and drop the top bit.
3. Keep the last 6 decimal digits, including leading zeros.

HOTP itself knows nothing about time or reuse. The pickup service adds both: each order gets its own counter, an expiry time and a saved state.

| Item | Value |
|---|---|
| Specification | [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226.html) |
| Implementation | our own code over Python's standard `hmac` and `hashlib`; no added dependency |
| PIN | 6 digits, as a string |
| Seed | 20 random bytes; at least 16 required |
| Counter | 0 to 2^64 - 1 in HOTP; the service starts at 0 and adds 1 per order |
| Default validity | 24 hours |
| Default attempt limit | 5 wrong PINs per order |
| Storage | one SQLite file |

## API

Import with `import pickup`. `src/` must be on the Python path: pytest does this through `pytest.ini`; for a script, run `PYTHONPATH=src python script.py`.

### Pickup service (locker app)

**`PickupService(path, clock=..., max_attempts=5)`** opens the database file, creating it if needed. The folder must exist. `clock` is a function returning Unix seconds; the default is the system clock. A bad `max_attempts` raises `ValueError`.

**`issue_pickup(order_id, customer_id, locker_id, parcel_id, seed, validity_seconds=86400)`** saves a new order and returns `(order, pin)`.
- IDs are text of 1 to 255 UTF-8 bytes, the limit of the signed order format. The limit counts bytes, not characters: a Hebrew letter takes two. `order_id` must be new.
- Raises `PickupError` for a malformed ID or validity, or a duplicate order ID, and `HotpError` for a malformed seed. Nothing is saved in either case.

**`validate_and_consume(order_id, customer_id, locker_id, pin, seed)`** checks a PIN, uses it up, and returns a `Result`. A malformed PIN counts as a wrong PIN. A malformed seed raises `HotpError` and costs no attempt.

| `Result` | Meaning | State change |
|---|---|---|
| `ACCEPTED` | Correct PIN. Returned at most once per order | becomes consumed |
| `UNKNOWN_ORDER` | No such order, or it belongs to another customer or locker | none |
| `ALREADY_CONSUMED` | The PIN was already used | none |
| `LOCKED` | Too many wrong PINs, including the one that reached the limit | locked permanently |
| `NOT_YET_VALID` | The current time is before `issued_at` | none |
| `EXPIRED` | The current time is at or past `expires_at` | none |
| `WRONG_PIN` | Wrong PIN, attempts remain | one failed attempt added |

Checks run in the table's order after `ACCEPTED`: a consumed order reports `ALREADY_CONSUMED` even after it expires.

**`get_order(order_id)`** returns the saved `PickupOrder`, or `None`.

`PickupOrder` is read-only: `order_id`, `customer_id`, `locker_id`, `parcel_id`, `counter`, `issued_at`, `expires_at`, `failed_attempts`, `state` (`State.UNUSED`, `CONSUMED` or `LOCKED`). It never contains the PIN or seed.

### HOTP functions (either app)

| Function | Returns |
|---|---|
| `pickup.generate_seed()` | 20 fresh random bytes |
| `pickup.hotp.generate(seed, counter)` | the PIN string |
| `pickup.hotp.verify(seed, counter, pin)` | `True` or `False`; a malformed PIN is `False` |

A malformed seed or counter raises `HotpError`. `verify` does not track use, expiry or attempts, so the locker must call `validate_and_consume` instead.

### Example

```python
import pickup

seed = pickup.generate_seed()  # once per customer and locker pair
service = pickup.PickupService("pickups.db")

order, pin = service.issue_pickup("order-1", "alice", "locker-1", "parcel-1", seed)

result = service.validate_and_consume("order-1", "alice", "locker-1", pin, seed)
assert result is pickup.Result.ACCEPTED

result = service.validate_and_consume("order-1", "alice", "locker-1", pin, seed)
assert result is pickup.Result.ALREADY_CONSUMED
```

## Where it fits

The project is two apps, the customer's phone and the locker, probably talking over UDP. This module does no networking.

| Step | Where | Module |
|---|---|---|
| 1. Provision keys and the seed | setup | team decision (G-04) |
| 2. **Issue the order and PIN** | locker app | **`issue_pickup`** |
| 3. Courier signs the order; customer receives the signed order and PIN | courier, phone | `signatures`; delivery is G-04 |
| 4. Handshake: agree on a secret, derive keys, exchange Finished | both | `handshake`, `kem`, `signatures` |
| 5. Send the PIN and signed order, encrypted and authenticated | phone to locker | `secure_channel` |
| 6. Check the session and the courier signature | locker app | D-08 |
| 7. **Validate and consume the PIN** | locker app | **`validate_and_consume`** |
| 8. Open only on `ACCEPTED`, then send the result back | locker app | D-08, `secure_channel` |

The PIN and the handshake are independent. The HOTP seed must not be derived from, or reused as, a session key or KEM secret.

## Black-box notes

**You must supply**
- A seed for each customer and locker pair. Never share one between pairs: both start at counter 0, so they would get the same PINs. This module does not store seeds.
- The same seed when issuing and when validating. A wrong but well-formed seed looks like a wrong PIN and costs an attempt.
- A database path that is kept between runs, for example in the gitignored `.secrets/` folder. Deleting the file restarts the counters, so old PINs would repeat: replace the seeds too.
- A correct clock. Turning it back extends validity, but never to before `issued_at`.

**You must check first**
- The session is confirmed (Finished verified) and the message is authentic and not a replay.
- The courier signature on the order is valid, and its fields match the saved order.
- `customer_id` is the customer authenticated by the handshake, not just an ID claimed in the message.

**Retrying**
- A repeated request never opens twice. After a success it returns `ALREADY_CONSUMED`.
- If the reply to a success is lost, the phone cannot get `ACCEPTED` by asking again. The transport should resend its saved reply.
- Drop duplicate packets before calling this module. A duplicated wrong PIN counts as two attempts.
- The PIN is consumed before the door opens. A crash in between leaves the parcel inside and the PIN used: safe, but it needs a new order.
- `issue_pickup` returns the PIN only once, and repeating it raises `PickupError`. A lost PIN can be recomputed with `hotp.generate(seed, order.counter)`.

**Never log or send**
- The seed: never log it, and never send it in a protocol message.
- The PIN: never log it or put it in order metadata. Send it only through the secure channel.
- The exact `Result`: log it locally, but consider telling the phone only "accepted" or "rejected", so an attacker learns less.

**Concurrency.** Threads and processes on one machine can share the database file. Each call is one SQLite transaction that takes the write lock before reading, so a second request waits and then sees the first one's result. If the lock stays busy for 5 seconds, `sqlite3.OperationalError` is raised: treat any exception as "do not open".

## Tests

Full project suite, run on 2026-12-27 with Python 3.15.3 on Linux (not yet run on the required 3.12):

```
.venv/bin/python -m pytest
```

Result: 293 passed, 74 of them pickup tests.

| Tested | How |
|---|---|
| HOTP matches the RFC | all 10 PINs of RFC 4226 Appendix D (counters 0-9), for `generate` and `verify` |
| PIN format and bad input | leading zeros; malformed PINs, seeds and counters |
| Issuing | ID binding, default and custom validity, separate counters, duplicate order, restart |
| Secrets | PIN and seed absent from the database files, order and logs |
| ID length | each ID: 255 bytes accepted, 256 refused, counted in bytes with Hebrew text; invalid UTF-8 refused |
| Validity window | rejected one second before the issue time without costing an attempt, accepted at the issue time and in the last second, rejected at the expiry time, with a fake clock |
| Single use and lockout | reuse, reuse after restart, fourth and fifth wrong PIN |
| Wrong customer, locker or order | rejected, and the order is unchanged |
| Concurrency | 8 threads at once: exactly one `ACCEPTED`; wrong PINs are all counted |

Not tested: separate processes sharing the file, and a power failure during a write. Both rely on SQLite's guarantees.

## Notes for the presentation

- **Why SHA-1 is acceptable here:** the known SHA-1 attacks find collisions. HOTP uses it inside HMAC, whose security does not depend on collision resistance, and RFC 4226 specifies it.
- **Why limit attempts:** a 6-digit PIN has only 1,000,000 values. Five guesses succeed with a chance of about 1 in 200,000.
- **HOTP or TOTP:** TOTP uses the time as the counter, so its codes change every 30 seconds or so. A pickup PIN must work for hours, so we use a counter per order and check expiry separately.
- **Limitation:** anyone can lock an order by sending five wrong PINs if they can reach this check. Checking the session and signature first (D-08) restricts that to authenticated customers.
