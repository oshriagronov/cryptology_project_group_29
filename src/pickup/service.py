"""Issuing and redeeming pickups. Runs in the locker app, which owns the database."""

import os
import time
from collections.abc import Callable
from enum import Enum

from contracts.wire import ProtocolError, encode_id

from . import hotp, store
from .store import PickupError, PickupOrder, PickupStore, State

DEFAULT_VALIDITY_SECONDS = 24 * 60 * 60
DEFAULT_MAX_ATTEMPTS = 5
MAX_TIME = 2**63 - 1  # the largest integer SQLite stores


def _unix_time() -> int:
    return int(time.time())


class Result(Enum):
    """Outcome of a redemption. Only ACCEPTED allows opening."""

    ACCEPTED = "accepted"
    UNKNOWN_ORDER = "unknown order"  # or it belongs to another customer or locker
    ALREADY_CONSUMED = "already consumed"
    LOCKED = "locked"
    NOT_YET_VALID = "not yet valid"
    EXPIRED = "expired"
    WRONG_PIN = "wrong pin"


class PickupService:
    def __init__(
        self,
        path: str | os.PathLike,
        clock: Callable[[], int] = _unix_time,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    ):
        """Open or create the database file. Its folder must exist.

        clock: returns whole Unix seconds as an int, so time.time does not fit.
        max_attempts: wrong PINs allowed per order before it locks.
        """
        if type(max_attempts) is not int or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        self._store = PickupStore(path)
        self._clock = clock
        self._max_attempts = max_attempts

    def issue_pickup(
        self,
        order_id: str,
        customer_id: str,
        locker_id: str,
        parcel_id: str,
        seed: bytes,
        validity_seconds: int = DEFAULT_VALIDITY_SECONDS,
    ) -> tuple[PickupOrder, str]:
        """Save a new order and return it with its PIN.

        The seed belongs to this customer and locker only. The PIN is not saved:
        deliver it to the customer, and never put it in the order metadata.
        Raises PickupError (bad ID, time or duplicate order) or HotpError (bad
        seed), and then saves nothing.
        """
        for value in (order_id, customer_id, locker_id, parcel_id):
            try:
                encode_id(value)  # the courier must be able to sign this ID
            except ProtocolError as error:
                raise PickupError("IDs must be text of 1 to 255 UTF-8 bytes") from error
        if type(validity_seconds) is not int or validity_seconds <= 0:
            raise PickupError("validity must be a positive number of whole seconds")
        with self._store.transaction() as db:
            if store.find(db, order_id):
                raise PickupError("this order ID was already issued")
            now = self._clock()
            if type(now) is not int or not 0 <= now <= MAX_TIME - validity_seconds:
                raise PickupError("issue and expiry times must be whole Unix seconds in range")
            counter = store.next_counter(db, customer_id, locker_id)
            pin = hotp.generate(seed, counter)
            order = PickupOrder(
                order_id, customer_id, locker_id, parcel_id, counter, now, now + validity_seconds
            )
            store.insert(db, order)
        return order, pin

    def get_order(self, order_id: str) -> PickupOrder | None:
        """Return the saved order, or None if there is none with this ID."""
        with self._store.transaction() as db:
            return store.find(db, order_id)

    def validate_and_consume(
        self, order_id: str, customer_id: str, locker_id: str, pin: str, seed: bytes
    ) -> Result:
        """Check a PIN and use it up. ACCEPTED is returned at most once per order.

        The caller must first check the session and the courier signature.
        LockerAuthorizer does: apps call that, not this. A wrong or malformed PIN
        costs an attempt. A malformed seed raises HotpError and costs none.
        """
        with self._store.transaction() as db:
            order = store.find(db, order_id)
            if order is None or (order.customer_id, order.locker_id) != (customer_id, locker_id):
                return Result.UNKNOWN_ORDER
            if order.state is State.CONSUMED:
                return Result.ALREADY_CONSUMED
            # Failures count against the current limit, even if it was lowered after them.
            if order.state is State.LOCKED or order.failed_attempts >= self._max_attempts:
                return Result.LOCKED
            now = self._clock()
            if now < order.issued_at:
                return Result.NOT_YET_VALID
            if now >= order.expires_at:
                return Result.EXPIRED
            if hotp.verify(seed, order.counter, pin):
                store.update(db, order_id, State.CONSUMED, order.failed_attempts)
                result = Result.ACCEPTED
            else:
                failures = order.failed_attempts + 1
                locked = failures >= self._max_attempts
                store.update(db, order_id, State.LOCKED if locked else State.UNUSED, failures)
                result = Result.LOCKED if locked else Result.WRONG_PIN
        # Only here, after the commit, may the caller learn the result.
        return result
