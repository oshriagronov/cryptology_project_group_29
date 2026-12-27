"""Persistent locker-side reservations for authenticated customer nonces."""

import sqlite3
from contextlib import closing
from pathlib import Path

from contracts import ProtocolError

_DATABASE = Path(__file__).resolve().parents[2] / ".secrets" / "handshake-replay.sqlite3"


def reserve_nonce(customer_id: str, na: bytes) -> None:
    """Commit before the locker responds. Even an aborted handshake burns Na."""
    try:
        _DATABASE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(_DATABASE)) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS reservations (
                    customer_id TEXT NOT NULL,
                    na BLOB NOT NULL,
                    PRIMARY KEY (customer_id, na)
                ) WITHOUT ROWID
            """)
            db.execute(
                "INSERT INTO reservations (customer_id, na) VALUES (?, ?)",
                (customer_id, na),
            )
            db.commit()
    except sqlite3.IntegrityError as error:
        raise ProtocolError("replayed customer nonce") from error
    except (OSError, sqlite3.Error) as error:
        raise ProtocolError("nonce reservation failed") from error
