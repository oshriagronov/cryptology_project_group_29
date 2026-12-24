"""Issuing pickups. Runs in the locker app, which owns the database."""

import os
import time
from collections.abc import Callable

from . import hotp, store
from .store import PickupError, PickupOrder, PickupStore

DEFAULT_VALIDITY_SECONDS = 24 * 60 * 60


def _unix_time() -> int:
    return int(time.time())


class PickupService:
    def __init__(self, path: str | os.PathLike, clock: Callable[[], int] = _unix_time):
        """Open or create the database. `clock` returns Unix seconds."""
        self._store = PickupStore(path)
        self._clock = clock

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
        """
        for value in (order_id, customer_id, locker_id, parcel_id):
            if not isinstance(value, str) or not value:
                raise PickupError("IDs must be non-empty strings")
        if type(validity_seconds) is not int or validity_seconds <= 0:
            raise PickupError("validity must be a positive number of whole seconds")
        with self._store.transaction() as db:
            if store.find(db, order_id):
                raise PickupError("this order ID was already issued")
            now = self._clock()
            counter = store.next_counter(db, customer_id, locker_id)
            pin = hotp.generate(seed, counter)
            order = PickupOrder(
                order_id, customer_id, locker_id, parcel_id, counter, now, now + validity_seconds
            )
            store.insert(db, order)
        return order, pin

    def get_order(self, order_id: str) -> PickupOrder | None:
        with self._store.transaction() as db:
            return store.find(db, order_id)
