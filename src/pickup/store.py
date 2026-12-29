"""Pickup orders in a SQLite file, so their state survives a locker restart."""

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import astuple, dataclass
from enum import Enum


class PickupError(Exception):
    """An order cannot be issued: malformed field, time out of range or duplicate order ID."""


class State(Enum):
    UNUSED = "unused"
    CONSUMED = "consumed"
    LOCKED = "locked"  # too many wrong PINs


@dataclass(frozen=True)
class PickupOrder:
    """One pickup. Holds the HOTP counter, never the PIN or the seed."""

    order_id: str
    customer_id: str
    locker_id: str
    parcel_id: str
    counter: int
    issued_at: int  # Unix seconds
    expires_at: int
    failed_attempts: int = 0
    state: State = State.UNUSED


_SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    locker_id TEXT NOT NULL,
    parcel_id TEXT NOT NULL,
    counter INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    failed_attempts INTEGER NOT NULL,
    state TEXT NOT NULL,
    UNIQUE (customer_id, locker_id, counter)
)
"""


class PickupStore:
    def __init__(self, path: str | os.PathLike):
        self._path = path
        with self.transaction() as db:
            db.execute(_SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run the block as one atomic step: all of it is saved, or none of it.

        BEGIN IMMEDIATE takes the write lock before anything is read, so a second
        thread or process waits here and then sees the first one's changes.
        """
        db = sqlite3.connect(self._path, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        finally:
            db.close()  # without a commit, closing undoes the changes


def next_counter(db: sqlite3.Connection, customer_id: str, locker_id: str) -> int:
    """Return the first counter not yet used. Orders are never deleted, so it is new."""
    return db.execute(
        "SELECT COALESCE(MAX(counter) + 1, 0) FROM orders WHERE customer_id = ? AND locker_id = ?",
        (customer_id, locker_id),
    ).fetchone()[0]


def insert(db: sqlite3.Connection, order: PickupOrder) -> None:
    *values, state = astuple(order)
    db.execute("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", (*values, state.value))


def find(db: sqlite3.Connection, order_id: str) -> PickupOrder | None:
    row = db.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
    return PickupOrder(*row[:-1], state=State(row[-1])) if row else None


def update(db: sqlite3.Connection, order_id: str, state: State, failed_attempts: int) -> None:
    db.execute(
        "UPDATE orders SET state = ?, failed_attempts = ? WHERE order_id = ?",
        (state.value, failed_attempts, order_id),
    )
