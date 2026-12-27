import pytest

from contracts import ProtocolError
from secure_channel import Channel


def test_fixture_sessions_round_trip_in_both_directions(sessions):
    customer, locker = sessions
    phone = Channel(customer)
    locker_channel = Channel(locker)

    first = phone.seal(b"request")
    assert locker_channel.open(first) == b"request"

    reply = locker_channel.seal(b"response")
    assert phone.open(reply) == b"response"


def test_fixture_session_rejects_replay(sessions):
    customer, locker = sessions
    phone = Channel(customer)
    locker_channel = Channel(locker)
    record = phone.seal(b"one")

    assert locker_channel.open(record) == b"one"
    with pytest.raises(ProtocolError):
        locker_channel.open(record)
