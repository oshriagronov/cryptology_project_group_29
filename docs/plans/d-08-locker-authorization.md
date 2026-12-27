# D-08: Locker authorization

Branch `feature/locker-authorization`, from `main`. New file `src/pickup/authorization.py`, locker app only. Standard library only, no networking.

Status: implemented. See [the notes](../algorithms/hotp.md#locker-authorization-locker-app).

Goal: one function decides whether the locker opens. Any failed check or error means it stays closed.

## Step 0: Prerequisite
- PR #3 merged, then `git merge origin/main` here. D-08 needs its `validate_and_consume`, and I don't want to copy that code into this branch.

## Step 1: Interface
- `LockerAuthorizer(locker_id, pickups, encode_order, verify_courier, seed_for, open_door)`.
- `pickups` is the real `PickupService`. The other modules are passed in as plain functions:
  - `encode_order(order) -> bytes`: the exact bytes the courier signs (team contract, G-04).
  - `verify_courier(message, signature) -> bool`: Oshri's verifier, already holding the trusted courier public key.
  - `seed_for(customer_id) -> bytes`: the HOTP seed for that customer at this locker.
  - `open_door(order_id)`: the simulated lock.
- `session` is the shared `ConfirmedSession`. It exists only after Finished is verified and carries the role, locker ID and `customer_id` proven in the handshake.
- No default fakes in `src/`: a missing dependency is an error, never a silent pass.

## Step 2: `authorize(session, order_id, signature, pin) -> Decision`
Checks run in this order:
1. Session is a `ConfirmedSession`, in the locker role, for this locker.
2. Order exists and belongs to the session's customer and this locker.
3. Courier signature is valid over the locker's own saved copy of the order, so altered order fields cannot pass.
4. `validate_and_consume`: consumed, locked, expired, PIN.
5. Only on `ACCEPTED`: call `open_door`, once.

- Failures in 1-3 never cost a PIN attempt.
- `Decision` has `opened` plus a detailed reason for the local log. The phone should be told only accepted or rejected.
- The PIN is consumed before the door opens. If `open_door` fails, the PIN stays used and the error is raised.

## Step 3: Tests (written first, fakes only in `tests/`)
- Valid request opens exactly once.
- Door stays closed for: unconfirmed session, wrong customer/locker/order, missing or forged signature, signature from another order, wrong PIN, expired, locked.
- Replay in the same session and in a new one; two simultaneous requests open once.
- Errors from the verifier, seed lookup or door: never an extra opening, and no PIN attempt used before step 4.

## Finish
- Run the full suite, extend `docs/algorithms/hotp.md` (API, flow, black-box notes), tick D-08. Push and PR only when you say so.

## Out of scope
- Real signatures and channel (I-03), the CLI apps and message parsing (I-04), D-09 and D-10, which were finished afterwards on the same branch.

## Decisions
- Agreed by Dean: the phone sends only order ID, signature and PIN, because the locker already has the saved order. Now part of [the shared protocol](../protocol.md#pickup-and-persistence).
- Agreed by Dean: the courier signs after the order is issued, so the signature covers the counter and expiry.
- Decided: no D-08 code until PR #3 is merged.
