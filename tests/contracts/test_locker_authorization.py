"""Locker authorization (D-08): the real pickup service with a fake courier verifier and door."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from struct import pack
from threading import Barrier
from types import SimpleNamespace

import pytest

import signatures
from contracts import encode_id
from pickup import HotpError, LockerAuthorizer, PickupService, Refusal, Result, State

SEED = b"12345678901234567890"  # RFC 4226 test seed
PIN = "287082"  # RFC 4226 Appendix D, counter 1: the counter of order O1
WRONG_PIN = "000000"


class FakeClock:
    now = 1_700_000_000  # the issue time of the shared signed_order fixture

    def __call__(self):
        return self.now


def encode_order(order):
    """The bytes the courier signs, as laid out in docs/protocol.md."""
    ids = (order.order_id, order.customer_id, order.locker_id, order.parcel_id)
    return b"G29/order/v1" + b"".join(map(encode_id, ids)) + pack(
        ">QQQ", order.counter, order.issued_at, order.expires_at
    )


def fail(*args):
    raise OSError("simulated failure")


class Locker:
    """Locker L1 holding the order of the shared fixture. Records each opening."""

    def __init__(self, path, verify_courier):
        self.path = path
        self.clock = FakeClock()
        self.doors = []
        self.pickups = PickupService(path, self.clock)
        self.pickups.issue_pickup("O0", "alice", "L1", "P0", SEED)  # uses counter 0
        self.pickups.issue_pickup("O1", "alice", "L1", "P1", SEED)
        self.parts = {
            "locker_id": "L1",
            "pickups": self.pickups,
            "encode_order": encode_order,
            "verify_courier": verify_courier,
            "seed_for": {"alice": SEED, "bob": SEED}.__getitem__,
            "open_door": self.doors.append,
        }

    def authorizer(self, **changes):
        return LockerAuthorizer(**(self.parts | changes))

    def order(self, order_id="O1"):
        return self.pickups.get_order(order_id)


@pytest.fixture
def locker(tmp_path, signed_order):
    return Locker(tmp_path / "pickups.db", signed_order[3])


@pytest.fixture
def signature(signed_order):
    return signed_order[2]


@pytest.fixture
def session(sessions):
    return sessions[1]


def assert_untouched(locker):
    assert locker.doors == []
    assert locker.order().state is State.UNUSED
    assert locker.order().failed_attempts == 0


def test_valid_request_opens_once_and_consumes_the_order(locker, session, signature):
    decision = locker.authorizer().authorize(session, "O1", signature, PIN)
    assert decision.opened is True
    assert decision.reason is Result.ACCEPTED
    assert locker.doors == ["O1"]
    assert locker.order().state is State.CONSUMED


def test_order_is_consumed_before_the_door_opens(locker, session, signature):
    states = []
    authorizer = locker.authorizer(open_door=lambda order_id: states.append(locker.order().state))
    authorizer.authorize(session, "O1", signature, PIN)
    assert states == [State.CONSUMED]


# Session


@pytest.mark.parametrize("change", ["customer role", "other locker", "no session", "unconfirmed"])
def test_request_outside_a_session_of_this_locker_is_refused(
    locker, sessions, session, signature, change
):
    bad = {
        "customer role": sessions[0],
        "other locker": replace(session, locker_id="L2"),
        "no session": None,
        "unconfirmed": SimpleNamespace(
            customer_id="alice", locker_id="L1", role=session.role, confirmed=False
        ),
    }[change]
    decision = locker.authorizer().authorize(bad, "O1", signature, PIN)
    assert decision.opened is False
    assert decision.reason is Refusal.NO_SESSION
    assert_untouched(locker)


# Order


@pytest.mark.parametrize("pin", [PIN, WRONG_PIN])
def test_another_customer_cannot_use_the_order(locker, session, signature, pin):
    bob = replace(session, customer_id="bob")
    # Refused before the seed lookup, so not only by the later PIN check.
    decision = locker.authorizer(seed_for=fail).authorize(bob, "O1", signature, pin)
    assert decision.reason is Result.UNKNOWN_ORDER
    assert_untouched(locker)


def test_order_of_another_locker_is_refused(locker, session, fake_signatures):
    order, pin = locker.pickups.issue_pickup("O2", "alice", "L2", "P2", SEED)
    public, private = fake_signatures.generate_key_pair()
    authorizer = locker.authorizer(
        verify_courier=lambda data, sig: fake_signatures.verify(public, data, sig),
        seed_for=fail,
    )
    signed = fake_signatures.sign(private, encode_order(order))
    decision = authorizer.authorize(session, "O2", signed, pin)
    assert decision.reason is Result.UNKNOWN_ORDER
    assert locker.doors == []
    assert locker.order("O2").state is State.UNUSED


def test_unknown_order_is_refused(locker, session, signature):
    decision = locker.authorizer().authorize(session, "missing", signature, PIN)
    assert decision.reason is Result.UNKNOWN_ORDER
    assert_untouched(locker)


# Courier signature


@pytest.mark.parametrize("bad", [None, b"", bytes(512)], ids=["none", "empty", "zeros"])
@pytest.mark.parametrize("pin", [PIN, WRONG_PIN])
def test_missing_or_malformed_signature_costs_no_attempt(locker, session, bad, pin):
    decision = locker.authorizer().authorize(session, "O1", bad, pin)
    assert decision.opened is False
    assert decision.reason is Refusal.BAD_SIGNATURE
    assert_untouched(locker)


def test_signature_by_another_key_is_refused(locker, session, signed_order, fake_signatures):
    _, forger = fake_signatures.generate_key_pair()
    forged = fake_signatures.sign(forger, signed_order[1])
    decision = locker.authorizer().authorize(session, "O1", forged, PIN)
    assert decision.reason is Refusal.BAD_SIGNATURE
    assert_untouched(locker)


def test_signature_of_another_order_is_refused(locker, session, signature):
    # O0 is also alice's order at L1, so only the signed bytes differ.
    decision = locker.authorizer().authorize(session, "O0", signature, "755224")
    assert decision.reason is Refusal.BAD_SIGNATURE
    assert locker.doors == []


@pytest.mark.parametrize(
    "change", [{"parcel_id": "P9"}, {"counter": 0}, {"issued_at": 0}, {"expires_at": 2**40}]
)
def test_order_changed_in_the_locker_database_is_refused(locker, session, signature, change):
    changed = replace(locker.order(), **change)

    class ChangedPickups:
        get_order = staticmethod(lambda order_id: changed)
        validate_and_consume = locker.pickups.validate_and_consume

    decision = locker.authorizer(pickups=ChangedPickups()).authorize(session, "O1", signature, PIN)
    assert decision.reason is Refusal.BAD_SIGNATURE
    assert_untouched(locker)


def test_only_true_from_the_verifier_counts_as_valid(locker, session, signature):
    authorizer = locker.authorizer(verify_courier=lambda data, sig: "yes")
    assert authorizer.authorize(session, "O1", signature, PIN).reason is Refusal.BAD_SIGNATURE
    assert_untouched(locker)


# PIN


def test_wrong_pin_costs_an_attempt_and_a_later_correct_pin_opens(locker, session, signature):
    authorizer = locker.authorizer()
    decision = authorizer.authorize(session, "O1", signature, WRONG_PIN)
    assert (decision.opened, decision.reason) == (False, Result.WRONG_PIN)
    assert locker.order().failed_attempts == 1
    assert locker.doors == []
    assert authorizer.authorize(session, "O1", signature, PIN).opened


def test_order_locked_by_wrong_pins_stays_closed(locker, session, signature):
    authorizer = locker.authorizer()
    for _ in range(5):
        authorizer.authorize(session, "O1", signature, WRONG_PIN)
    decision = authorizer.authorize(session, "O1", signature, PIN)
    assert (decision.opened, decision.reason) == (False, Result.LOCKED)
    assert locker.doors == []


@pytest.mark.parametrize("seconds, reason", [(-1, Result.NOT_YET_VALID), (86400, Result.EXPIRED)])
def test_pin_outside_its_time_window_is_refused(locker, session, signature, seconds, reason):
    locker.clock.now += seconds
    decision = locker.authorizer().authorize(session, "O1", signature, PIN)
    assert (decision.opened, decision.reason) == (False, reason)
    assert_untouched(locker)


# Replay and concurrency


@pytest.mark.parametrize("new_session", [False, True], ids=["same session", "new session"])
def test_replayed_request_does_not_open_again(locker, session, signature, new_session):
    locker.authorizer().authorize(session, "O1", signature, PIN)
    if new_session:
        session = replace(session, session_id=b"\x01" * 32)
    decision = locker.authorizer().authorize(session, "O1", signature, PIN)
    assert (decision.opened, decision.reason) == (False, Result.ALREADY_CONSUMED)
    assert locker.doors == ["O1"]


def test_replay_after_a_locker_restart_does_not_open_again(locker, session, signature):
    locker.authorizer().authorize(session, "O1", signature, PIN)
    restarted = locker.authorizer(pickups=PickupService(locker.path, locker.clock))
    assert restarted.authorize(session, "O1", signature, PIN).reason is Result.ALREADY_CONSUMED
    assert locker.doors == ["O1"]


def test_simultaneous_requests_open_once(locker, session, signature):
    workers = 8
    authorizer = locker.authorizer()
    barrier = Barrier(workers)

    def attempt(_):
        barrier.wait()
        return authorizer.authorize(session, "O1", signature, PIN).opened

    with ThreadPoolExecutor(workers) as pool:
        assert sum(pool.map(attempt, range(workers))) == 1
    assert locker.doors == ["O1"]


# Errors


@pytest.mark.parametrize("part", ["encode_order", "verify_courier", "seed_for"])
def test_error_before_the_pin_check_leaves_the_order_untouched(locker, session, signature, part):
    with pytest.raises(OSError):
        locker.authorizer(**{part: fail}).authorize(session, "O1", signature, PIN)
    assert_untouched(locker)


def test_malformed_seed_leaves_the_order_untouched(locker, session, signature):
    with pytest.raises(HotpError):
        locker.authorizer(seed_for=lambda _: b"").authorize(session, "O1", signature, PIN)
    assert_untouched(locker)


def test_door_failure_is_raised_and_the_order_stays_consumed(locker, session, signature):
    with pytest.raises(OSError):
        locker.authorizer(open_door=fail).authorize(session, "O1", signature, PIN)
    decision = locker.authorizer().authorize(session, "O1", signature, PIN)
    assert decision.reason is Result.ALREADY_CONSUMED
    assert locker.doors == []


@pytest.mark.parametrize(
    "part", ["locker_id", "pickups", "encode_order", "verify_courier", "seed_for", "open_door"]
)
def test_every_dependency_is_required(locker, part):
    parts = {name: value for name, value in locker.parts.items() if name != part}
    with pytest.raises(TypeError):
        LockerAuthorizer(**parts)


# Real signatures


def test_real_courier_signature_opens_and_a_forged_one_does_not(locker, session):
    public, private = signatures.generate_key_pair()
    _, forger = signatures.generate_key_pair()
    message = encode_order(locker.order())
    authorizer = locker.authorizer(
        verify_courier=lambda data, sig: signatures.verify(public, data, sig)
    )
    for bad in (None, b"", signatures.sign(forger, message)):
        assert authorizer.authorize(session, "O1", bad, PIN).reason is Refusal.BAD_SIGNATURE
    assert_untouched(locker)
    assert authorizer.authorize(session, "O1", signatures.sign(private, message), PIN).opened
    assert locker.doors == ["O1"]
