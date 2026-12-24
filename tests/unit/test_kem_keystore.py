"""Key files: the locker keeps its private key, the phone pins the public key (D-03)."""

import os
import stat

import pytest

import kem


@pytest.fixture(scope="module")
def key_pair():
    return kem.generate_key_pair()


def test_saved_keys_work_after_reload(tmp_path, key_pair):
    kem.save_public_key(tmp_path / "locker.pub", key_pair[0])
    kem.save_private_key(tmp_path / "locker.key", key_pair[1])
    ciphertext, secret = kem.encapsulate(kem.load_public_key(tmp_path / "locker.pub"))
    assert kem.decapsulate(kem.load_private_key(tmp_path / "locker.key"), ciphertext) == secret


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_private_key_file_is_owner_only(tmp_path, key_pair):
    path = tmp_path / "locker.key"
    kem.save_private_key(path, key_pair[1])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_save_creates_missing_folder(tmp_path, key_pair):
    path = tmp_path / ".secrets" / "locker.key"
    kem.save_private_key(path, key_pair[1])
    assert path.read_bytes() == key_pair[1]


def test_save_never_overwrites_a_key(tmp_path, key_pair):
    path = tmp_path / "locker.key"
    path.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        kem.save_private_key(path, key_pair[1])
    with pytest.raises(FileExistsError):
        kem.save_public_key(path, key_pair[0])
    assert path.read_bytes() == b"existing"


def test_save_rejects_swapped_keys(tmp_path, key_pair):
    with pytest.raises(kem.KemError):
        kem.save_public_key(tmp_path / "locker.pub", key_pair[1])
    with pytest.raises(kem.KemError):
        kem.save_private_key(tmp_path / "locker.key", key_pair[0])
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("load", ["load_public_key", "load_private_key"])
def test_load_rejects_truncated_file(tmp_path, load):
    path = tmp_path / "key"
    path.write_bytes(bytes(10))
    with pytest.raises(kem.KemError):
        getattr(kem, load)(path)


@pytest.mark.parametrize("load", ["load_public_key", "load_private_key"])
def test_load_missing_file_fails(tmp_path, load):
    with pytest.raises(FileNotFoundError):
        getattr(kem, load)(tmp_path / "absent")
