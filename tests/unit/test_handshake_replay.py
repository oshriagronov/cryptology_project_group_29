"""Persistent nonce reservations with independent SQLite connections."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from contracts import ProtocolError
from handshake import replay


@pytest.fixture
def database(tmp_path, monkeypatch):
    path = tmp_path / "locker" / "replay.sqlite3"
    monkeypatch.setattr(replay, "_DATABASE", path)
    return path


def test_customer_and_nonce_are_both_part_of_the_key(database):
    replay.reserve_nonce("alice", bytes(32))
    replay.reserve_nonce("Alice", bytes(32))
    replay.reserve_nonce("alice", b"N" * 32)
    with pytest.raises(ProtocolError, match="replayed"):
        replay.reserve_nonce("alice", bytes(32))


def test_reservation_survives_process_exit(database):
    script = """
import sys
from pathlib import Path
from handshake import replay
replay._DATABASE = Path(sys.argv[1])
replay.reserve_nonce("alice", bytes(32))
"""
    subprocess.run(
        [sys.executable, "-c", script, str(database)],
        cwd=Path(replay.__file__).parents[1],
        check=True,
    )
    with pytest.raises(ProtocolError, match="replayed"):
        replay.reserve_nonce("alice", bytes(32))


def test_concurrent_duplicates_have_one_winner(database):
    start = Barrier(4)

    def attempt():
        start.wait(timeout=5)
        replay.reserve_nonce("alice", bytes(32))

    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = [pool.submit(attempt) for _ in range(4)]
    errors = [attempt.exception() for attempt in attempts]
    assert errors.count(None) == 1
    for error in errors:
        if error is not None:
            assert isinstance(error, ProtocolError)
            assert str(error) == "replayed customer nonce"
