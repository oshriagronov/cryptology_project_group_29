"""Key files. The locker keeps its private key; the phone pins the locker's public key.

Files hold the raw key bytes. Saving never overwrites: replacing the locker key
breaks every phone that pinned the old one, so it must be a deliberate delete.
"""

import os
from pathlib import Path

from .ml_kem_512 import PRIVATE_KEY_BYTES, PUBLIC_KEY_BYTES, check_bytes


def save_private_key(path: str | os.PathLike, private_key: bytes) -> None:
    """Write the private key, readable by the owner only (on POSIX systems)."""
    check_bytes("private key", private_key, PRIVATE_KEY_BYTES)
    _write_new(path, private_key, 0o600)


def load_private_key(path: str | os.PathLike) -> bytes:
    """Raise KemError if the file has the wrong size, FileNotFoundError if it is missing."""
    return _read(path, "private key file", PRIVATE_KEY_BYTES)


def save_public_key(path: str | os.PathLike, public_key: bytes) -> None:
    """Write the public key for provisioning the phone. Raise FileExistsError if it exists."""
    check_bytes("public key", public_key, PUBLIC_KEY_BYTES)
    _write_new(path, public_key, 0o644)


def load_public_key(path: str | os.PathLike) -> bytes:
    """Return the pinned key. Raises like load_private_key."""
    return _read(path, "public key file", PUBLIC_KEY_BYTES)


def _write_new(path: str | os.PathLike, data: bytes, mode: int) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The mode is set at creation, so the key is never readable by others.
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, mode)) as file:
        file.write(data)


def _read(path: str | os.PathLike, name: str, size: int) -> bytes:
    data = Path(path).read_bytes()
    check_bytes(name, data, size)
    return data
