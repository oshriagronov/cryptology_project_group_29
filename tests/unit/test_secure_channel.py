from struct import unpack

import pytest

from contracts import ConfirmedSession, Kind, ProtocolError, Role, TrafficKeys, frame
from contracts.wire import HEADER
from secure_channel import (
    Channel,
    Noekeon,
    decrypt,
    decrypt_block,
    encrypt,
    encrypt_block,
)


ZERO_KEY = bytes(16)
ZERO_IV = bytes(16)


@pytest.fixture
def sessions():
    customer = ConfirmedSession(
        "alice",
        "L1",
        Role.CUSTOMER,
        bytes(32),
        TrafficKeys(b"A" * 16, b"B" * 32),
        TrafficKeys(b"C" * 16, b"D" * 32),
        True,
    )
    locker = ConfirmedSession(
        "alice",
        "L1",
        Role.LOCKER,
        bytes(32),
        TrafficKeys(b"C" * 16, b"D" * 32),
        TrafficKeys(b"A" * 16, b"B" * 32),
        True,
    )
    return customer, locker


def test_noekeon_zero_vector_and_block_inverse():
    ciphertext = encrypt_block(ZERO_KEY, bytes(16))
    assert ciphertext.hex() == "b1656851699e29fa24b70148503d2dfc"
    assert decrypt_block(ZERO_KEY, ciphertext) == bytes(16)


def test_noekeon_class_and_ofb_round_trip():
    cipher = Noekeon(b"K" * 16)
    assert cipher.decrypt_block(cipher.encrypt_block(b"P" * 16)) == b"P" * 16
    plaintext = b"abc" * 300
    ciphertext = encrypt(b"K" * 16, bytes([1]) * 16, plaintext)
    assert decrypt(b"K" * 16, bytes([1]) * 16, ciphertext) == plaintext


def test_ofb_published_first_feedback_block():
    plaintext = bytes(16)
    assert encrypt(ZERO_KEY, ZERO_IV, plaintext).hex() == (
        "b1656851699e29fa24b70148503d2dfc"
    )


@pytest.mark.parametrize("key", [b"", bytes(15), bytes(17), "16 bytes"])
def test_bad_noekeon_key(key):
    with pytest.raises(ProtocolError):
        encrypt_block(key, bytes(16))


@pytest.mark.parametrize("block", [b"", bytes(15), bytes(17), "block"])
def test_bad_noekeon_block(block):
    with pytest.raises(ProtocolError):
        encrypt_block(ZERO_KEY, block)


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 32, 33, 65447])
def test_channel_round_trip_lengths(sessions, length):
    customer, locker = sessions
    sender = Channel(customer)
    receiver = Channel(locker)
    plaintext = bytes((index % 251 for index in range(length)))
    record = sender.seal(plaintext)
    assert receiver.open(record) == plaintext


def test_channel_empty_record_and_two_directions(sessions):
    customer, locker = sessions
    phone = Channel(customer)
    locker_channel = Channel(locker)
    phone_to_locker = phone.seal(b"request")
    assert locker_channel.open(phone_to_locker) == b"request"
    locker_to_phone = locker_channel.seal(b"reply")
    assert phone.open(locker_to_phone) == b"reply"


def test_unique_ivs_and_sequence_numbers(sessions):
    customer, _ = sessions
    channel = Channel(customer)
    records = [channel.seal(b"x") for _ in range(3)]
    sequences = [
        unpack(">Q", record[HEADER.size + 33:HEADER.size + 41])[0]
        for record in records
    ]
    ivs = [record[HEADER.size + 41:HEADER.size + 57] for record in records]
    assert sequences == [0, 1, 2]
    assert ivs == [b"\x00" * 8 + index.to_bytes(8, "big") for index in range(3)]


@pytest.mark.parametrize("mutation", ["ciphertext", "iv", "header", "tag"])
def test_channel_rejects_modifications(sessions, mutation):
    customer, locker = sessions
    sender = Channel(customer)
    receiver = Channel(locker)
    record = bytearray(sender.seal(b"protected"))
    if mutation == "ciphertext":
        record[-33] ^= 1
    elif mutation == "iv":
        record[HEADER.size + 41] ^= 1
    elif mutation == "header":
        record[0] ^= 1
    else:
        record[-1] ^= 1
    with pytest.raises(ProtocolError):
        receiver.open(bytes(record))
    with pytest.raises(ProtocolError):
        receiver.open(bytes(record))


def test_channel_rejects_replay_wrong_session_direction_and_malformed(sessions):
    customer, locker = sessions
    sender = Channel(customer)
    receiver = Channel(locker)
    record = sender.seal(b"one")
    assert receiver.open(record) == b"one"
    with pytest.raises(ProtocolError):
        receiver.open(record)

    wrong_session = bytearray(sender.seal(b"two"))
    wrong_session[HEADER.size:HEADER.size + 32] = bytes(32)
    with pytest.raises(ProtocolError):
        Channel(locker).open(bytes(wrong_session))

    wrong_direction = bytearray(sender.seal(b"three"))
    wrong_direction[HEADER.size + 32] ^= 1
    with pytest.raises(ProtocolError):
        Channel(locker).open(bytes(wrong_direction))

    for malformed in (b"", bytes(94), frame(Kind.HELLO, b"x")):
        with pytest.raises(ProtocolError):
            Channel(locker).open(malformed)


def test_channel_does_not_advance_on_invalid_record(sessions):
    customer, locker = sessions
    sender = Channel(customer)
    receiver = Channel(locker)
    first = bytearray(sender.seal(b"first"))
    first[-1] ^= 1
    with pytest.raises(ProtocolError):
        receiver.open(bytes(first))

    valid = sender.seal(b"second")
    # The sender advanced once while receiver did not; a fresh receiver would
    # also need to observe the sender's sequence. This channel is closed after failure.
    with pytest.raises(ProtocolError):
        receiver.open(valid)
