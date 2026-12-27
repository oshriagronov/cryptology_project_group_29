# HOTP, pickup state and locker authorization (Din, D-05 to D-08)

Status: implemented in `src/pickup/` and tested with a fake courier verifier, session and door. The real signature verifier and secure channel are connected in I-03. The order format and delivery rules are in the [protocol](../protocol.md#pickup-and-persistence).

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

**For other modules and agents.** The locker app needs two calls: `PickupService.issue_pickup` to create an order and `LockerAuthorizer.authorize` to open. Everything else supports those two. The shared types `Pickup`, `Authorizer`, `Order` and `Hotp` are in [`src/contracts/__init__.py`](../../src/contracts/__init__.py): `PickupService` is the `Pickup`, `LockerAuthorizer` is the `Authorizer`, `PickupOrder` is the `Order`, and the module `pickup.hotp` is the `Hotp`.

Import with `import pickup`. `src/` must be on the Python path: pytest does this through `pytest.ini`; for a script, run `PYTHONPATH=src python script.py`.

### Pickup service (locker app)

**`PickupService(path, clock=..., max_attempts=5)`** opens the database file, creating it if needed. The folder must exist. `":memory:"` does not work, because every call opens the file again. `clock` is a function returning whole Unix seconds as an `int`; the default is the system clock. `time.time` returns a float, so it is refused when issuing. `max_attempts` is 5 in the [protocol](../protocol.md#pickup-and-persistence): change it only in tests. A bad `max_attempts` raises `ValueError`.

**`issue_pickup(order_id, customer_id, locker_id, parcel_id, seed, validity_seconds=86400)`** saves a new order and returns `(order, pin)`.
- IDs are text of 1 to 255 UTF-8 bytes, the limit of the signed order format. The limit counts bytes, not characters: a Hebrew letter takes two. `order_id` must be new.
- `validity_seconds` is a positive `int`.
- Raises `PickupError` for a malformed ID or validity, a time that is not a whole number or is too large to store, or a duplicate order ID, and `HotpError` for a malformed seed. Nothing is saved in either case.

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

#### Order states

```mermaid
stateDiagram-v2
    [*] --> UNUSED: issue_pickup
    UNUSED --> UNUSED: wrong PIN 1 to 4
    UNUSED --> CONSUMED: correct PIN in time
    UNUSED --> LOCKED: wrong PIN 5
    CONSUMED --> [*]
    LOCKED --> [*]
```

`CONSUMED` and `LOCKED` are final. Expiry is not a saved state: it is computed from the clock on every call, so an expired order stays `UNUSED` in the database and is still refused.

### Locker authorization (locker app)

**`LockerAuthorizer(locker_id, pickups, encode_order, verify_courier, seed_for, open_door)`** connects the locker's parts. All are required, so a missing part is an error and never a skipped check.

| Argument | What it is |
|---|---|
| `locker_id` | this locker's own ID |
| `pickups` | the `PickupService` |
| `encode_order(order)` | returns the exact bytes the courier signs, as laid out in the [protocol](../protocol.md#pickup-and-persistence). Not in `src/` yet: it belongs to O-08 |
| `verify_courier(message, signature)` | wraps `signatures.verify(courier_public_key, message, signature)`; checks with the pinned courier public key; only `True` counts as valid |
| `seed_for(customer_id)` | returns that customer's HOTP seed at this locker |
| `open_door(order_id)` | the simulated lock |

**`authorize(session, order_id, signature, pin)`** returns a `Decision` with `opened` (`bool`) and `reason`.

| Argument | Type |
|---|---|
| `session` | the locker's `ConfirmedSession` from the handshake |
| `order_id` | `str`, decoded from the request |
| `signature` | `bytes`, 512 for a real ElGamal signature. Missing or malformed is refused |
| `pin` | `str` of 6 ASCII digits, so decode the 6 request bytes first |

 The phone sends only the order ID, courier signature and PIN. The locker uses its own saved order.

| Check, in order | `reason` if it fails | Costs a PIN attempt |
|---|---|---|
| A `ConfirmedSession` in the locker role, for this locker | `Refusal.NO_SESSION` | no |
| The order exists and belongs to the session's customer and this locker | `Result.UNKNOWN_ORDER` | no |
| The courier signature is valid over the saved order | `Refusal.BAD_SIGNATURE` | no |
| `validate_and_consume` | its `Result` | only a wrong PIN |

The door opens only on `Result.ACCEPTED`, once, after the order is saved as consumed. An error in any part (for example `HotpError`, `sqlite3.Error` or an unknown customer in `seed_for`) is raised and must be treated as denied. If `open_door` itself fails, the order stays consumed.

- **Why the PIN is last:** a correct PIN is used up by the check. If the signature failed after it, the customer would lose the PIN with the door closed.
- **Why the saved order is verified:** a changed parcel, counter or expiry in the database no longer matches what the courier signed.
- **Two signatures:** the customer's, in the handshake, proves who is asking. The courier's, on the order, proves the pickup was approved.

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

Opening the locker. `encode_order` is written out here only until O-08 provides it. `session` comes from the handshake:

```python
from struct import pack

import pickup
import signatures
from contracts import encode_id


def encode_order(order):
    ids = (order.order_id, order.customer_id, order.locker_id, order.parcel_id)
    return b"G29/order/v1" + b"".join(map(encode_id, ids)) + pack(
        ">QQQ", order.counter, order.issued_at, order.expires_at
    )


# Setup: issue the order, then the courier signs it.
seeds = {"alice": pickup.generate_seed()}
service = pickup.PickupService("pickups.db")
order, pin = service.issue_pickup("order-2", "alice", "locker-1", "parcel-2", seeds["alice"])
courier_public, courier_private = signatures.generate_key_pair()
courier_signature = signatures.sign(courier_private, encode_order(order))

# Locker startup.
authorizer = pickup.LockerAuthorizer(
    locker_id="locker-1",
    pickups=service,
    encode_order=encode_order,
    verify_courier=lambda message, sig: signatures.verify(courier_public, message, sig),
    seed_for=seeds.__getitem__,
    open_door=lambda order_id: print("open", order_id),
)


# One request that arrived through the secure channel.
def handle(session, order_id, signature, pin):
    try:
        return authorizer.authorize(session, order_id, signature, pin).opened
    except Exception:
        return False  # any error means denied; log it on the locker only
```

## Where it fits

The project is two apps, the customer's phone and the locker, talking over TCP. This module does no networking.

| Step | Where | Module |
|---|---|---|
| 1. Provision keys and the seed | setup | offline, see the protocol |
| 2. **Issue the order and PIN** | setup, into the locker's database | **`issue_pickup`** |
| 3. Courier signs the order; customer receives the order ID, signature and PIN | courier, phone | `signatures`; delivered offline |
| 4. Handshake: agree on a secret, derive keys, exchange Finished | both | `handshake`, `kem`, `signatures` |
| 5. Send the order ID, courier signature and PIN, encrypted and authenticated | phone to locker | `secure_channel` |
| 6. Check the session, the order and the courier signature | locker app | **`LockerAuthorizer`** |
| 7. **Validate and consume the PIN** | locker app | **`validate_and_consume`**, called by `LockerAuthorizer` |
| 8. Open only on `ACCEPTED`, then send the result back | locker app | **`LockerAuthorizer`**, then `secure_channel` |

The PIN and the handshake are independent. The HOTP seed must not be derived from, or reused as, a session key or KEM secret.

## Black-box notes

**You must supply**
- A seed for each customer and locker pair. Never share one between pairs: both start at counter 0, so they would get the same PINs. This module does not store seeds.
- The same seed when issuing and when validating. A wrong but well-formed seed looks like a wrong PIN and costs an attempt.
- A database path that is kept between runs, for example in the gitignored `.secrets/` folder. Deleting the file restarts the counters, so old PINs would repeat: replace the seeds too.
- A correct clock. Turning it back extends validity, but never to before `issued_at`.

**Checked by `LockerAuthorizer`** (do this yourself only if you call `validate_and_consume` directly)
- The session is confirmed (Finished verified). The secure channel must already have rejected modified and replayed records.
- The courier signature is valid over the saved order.
- `customer_id` is the customer authenticated by the handshake, not just an ID claimed in the message.

**Retrying**
- A repeated request never opens twice. After a success it returns `ALREADY_CONSUMED`.
- If the reply to a success is lost, the locker has already opened. Asking again in a new session is denied.
- The secure channel must reject replayed records before calling this module. A wrong PIN delivered twice counts as two attempts.
- The PIN is consumed before the door opens. A crash in between leaves the parcel inside and the PIN used: safe, but it needs a new order.
- `issue_pickup` returns the PIN only once, and repeating it raises `PickupError`. A lost PIN can be recomputed with `hotp.generate(seed, order.counter)`.

**Never log or send**
- The seed: never log it, and never send it in a protocol message.
- The PIN: never log it or put it in order metadata. Send it only through the secure channel.
- The exact `reason` or `Result`: log it on the locker only. The [protocol](../protocol.md#pickup-and-persistence) sends the phone one byte, opened or denied, so an attacker learns less.

**Concurrency.** Threads and processes on one machine can share the database file. Each call is one SQLite transaction that takes the write lock before reading, so a second request waits and then sees the first one's result. If the lock stays busy for 5 seconds, `sqlite3.OperationalError` is raised: treat any exception as "do not open".

## Tests

Full project suite, run on 2026-12-27 with Python 3.12.12 on Linux ([setup](../../README.md#development-setup)):

```sh
.venv/bin/python -m pytest -q
```

Result: 343 passed, 169 of them pickup tests (43 for locker authorization). They are in `tests/unit/test_hotp.py`, `test_pickup_issue.py`, `test_pickup_redeem.py` and `tests/contracts/test_locker_authorization.py`.

| Tested | How |
|---|---|
| HOTP matches the RFC | all 10 PINs of RFC 4226 Appendix D (counters 0-9), for `generate` and `verify` |
| PIN format and bad input | leading zeros; malformed PINs, seeds and counters |
| Issuing | ID binding, default, custom and too large validity, a clock without whole seconds, separate counters, duplicate order, restart |
| Secrets | PIN and seed absent from the database files, order and logs |
| ID length | each ID: 255 bytes accepted, 256 refused, counted in bytes with Hebrew text; invalid UTF-8 refused |
| Validity window | rejected one second before the issue time without costing an attempt, accepted at the issue time and in the last second, rejected at the expiry time, with a fake clock |
| Single use and lockout | reuse, reuse after restart, fourth and fifth wrong PIN, a limit lowered between restarts |
| Wrong customer, locker or order | rejected, and the order is unchanged |
| Concurrency | 8 threads at once: exactly one `ACCEPTED`; wrong PINs are all counted |
| Authorization: session | customer role, another locker, no session, unconfirmed look-alike |
| Authorization: courier signature | missing, malformed, another key, another order, order changed in the database; no attempt counted |
| Authorization: real ElGamal | a real courier signature opens; a missing one or one by another key does not |
| Authorization: opening | opens once, after consumption; replay in the same session, in a new one and after a restart; 8 simultaneous requests |
| Authorization: errors | failing encoder, verifier, seed lookup or door never opens the locker |

Checked once by hand, not in the suite: 24 simultaneous requests from 6 separate processes gave exactly one `ACCEPTED`. Not tested: a power failure during a write, which relies on SQLite's guarantees.

## Notes for the presentation

- **Why SHA-1 is acceptable here:** the known SHA-1 attacks find collisions. HOTP uses it inside HMAC, whose security does not depend on collision resistance, and RFC 4226 specifies it.
- **Why limit attempts:** a 6-digit PIN has only 1,000,000 values. Five guesses succeed with a chance of about 1 in 200,000.
- **Counter or time:** the counter decides which PIN is correct, and the clock decides when it is accepted. A HOTP value alone never expires, so `issued_at` and `expires_at` are saved with the order and covered by the courier signature.
- **HOTP or TOTP:** TOTP uses the time as the counter, so its codes change every 30 seconds or so. A pickup PIN must work for hours, so we use a counter per order and check expiry separately.
- **Limitation:** anyone can lock an order by sending five wrong PINs if they can reach this check. `LockerAuthorizer` checks the session and signature first, which restricts that to the order's own customer.
