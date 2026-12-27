"""Redeeming a PIN: single use, expiry, lockout and concurrency (D-07)."""

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from pickup import HotpError, PickupService, Result, State

SEED = b"12345678901234567890"  # RFC 4226 test seed
WRONG_PIN = "000000"  # the first order uses counter 0, whose PIN is 755224
START = 1_800_000_000


class FakeClock:
    now = START

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def path(tmp_path):
    return tmp_path / "pickups.db"


@pytest.fixture
def service(path, clock):
    return PickupService(path, clock)


@pytest.fixture
def pin(service):
    """The PIN of order-1, valid for 60 seconds."""
    return service.issue_pickup("order-1", "alice", "locker-1", "parcel-1", SEED, 60)[1]


def redeem(service, pin, order_id="order-1", customer_id="alice", locker_id="locker-1"):
    return service.validate_and_consume(order_id, customer_id, locker_id, pin, SEED)


def test_correct_pin_is_accepted_and_consumed(service, pin):
    assert redeem(service, pin) is Result.ACCEPTED
    assert service.get_order("order-1").state is State.CONSUMED


def test_pin_works_only_once(service, pin):
    redeem(service, pin)
    assert redeem(service, pin) is Result.ALREADY_CONSUMED


def test_consumed_pin_stays_consumed_after_restart(service, path, clock, pin):
    redeem(service, pin)
    assert redeem(PickupService(path, clock), pin) is Result.ALREADY_CONSUMED


def test_pin_is_rejected_before_the_issue_time(service, clock, pin):
    clock.now = START - 1
    assert redeem(service, pin) is Result.NOT_YET_VALID
    assert service.get_order("order-1").state is State.UNUSED


def test_pin_is_accepted_at_the_issue_time(service, clock, pin):
    clock.now = START
    assert redeem(service, pin) is Result.ACCEPTED


def test_early_pin_still_works_once_the_order_starts(service, clock, pin):
    clock.now = START - 1
    redeem(service, pin)
    clock.now = START
    assert redeem(service, pin) is Result.ACCEPTED


def test_wrong_pin_before_the_issue_time_costs_no_attempt(service, clock, pin):
    clock.now = START - 1
    assert redeem(service, WRONG_PIN) is Result.NOT_YET_VALID
    assert service.get_order("order-1").failed_attempts == 0


def test_consumed_order_reports_consumed_even_before_the_issue_time(service, clock, pin):
    redeem(service, pin)
    clock.now = START - 1
    assert redeem(service, pin) is Result.ALREADY_CONSUMED


def test_pin_is_accepted_in_its_last_second(service, clock, pin):
    clock.now = START + 59
    assert redeem(service, pin) is Result.ACCEPTED


def test_pin_is_rejected_at_the_expiry_time(service, clock, pin):
    clock.now = START + 60
    assert redeem(service, pin) is Result.EXPIRED
    assert service.get_order("order-1").state is State.UNUSED


def test_wrong_pin_is_counted_and_a_later_correct_pin_works(service, pin):
    assert redeem(service, WRONG_PIN) is Result.WRONG_PIN
    assert service.get_order("order-1").failed_attempts == 1
    assert redeem(service, pin) is Result.ACCEPTED


def test_fourth_wrong_pin_does_not_lock(service, pin):
    for _ in range(4):
        redeem(service, WRONG_PIN)
    assert redeem(service, pin) is Result.ACCEPTED


def test_fifth_wrong_pin_locks_the_order_for_good(service, path, clock, pin):
    results = [redeem(service, WRONG_PIN) for _ in range(5)]
    assert results == [Result.WRONG_PIN] * 4 + [Result.LOCKED]
    assert redeem(service, pin) is Result.LOCKED
    assert redeem(PickupService(path, clock), pin) is Result.LOCKED


def test_attempt_limit_can_be_changed(path, clock, pin):
    strict = PickupService(path, clock, max_attempts=1)
    assert redeem(strict, WRONG_PIN) is Result.LOCKED


def test_lower_attempt_limit_after_restart_applies_to_earlier_failures(service, path, clock, pin):
    for _ in range(3):
        redeem(service, WRONG_PIN)
    strict = PickupService(path, clock, max_attempts=3)
    assert redeem(strict, pin) is Result.LOCKED


@pytest.mark.parametrize("limit", [0, -1, 1.5, True, None])
def test_malformed_attempt_limit_is_refused(path, limit):
    with pytest.raises(ValueError):
        PickupService(path, max_attempts=limit)


@pytest.mark.parametrize(
    "ids", [{"order_id": "other"}, {"customer_id": "bob"}, {"locker_id": "locker-2"}]
)
def test_wrong_ids_are_rejected_and_do_not_touch_the_order(service, pin, ids):
    before = service.get_order("order-1")
    assert redeem(service, pin, **ids) is Result.UNKNOWN_ORDER
    assert redeem(service, WRONG_PIN, **ids) is Result.UNKNOWN_ORDER
    assert service.get_order("order-1") == before


def test_pin_of_another_order_is_rejected(service, pin):
    _, second_pin = service.issue_pickup("order-2", "alice", "locker-1", "parcel-2", SEED)
    assert redeem(service, second_pin) is Result.WRONG_PIN


def test_malformed_seed_raises_and_costs_no_attempt(service, pin):
    with pytest.raises(HotpError):
        service.validate_and_consume("order-1", "alice", "locker-1", pin, b"short")
    assert service.get_order("order-1").failed_attempts == 0


def run_together(path, clock, pin, workers=8):
    """Redeem from several threads at once, each with its own service."""
    services = [PickupService(path, clock) for _ in range(workers)]
    barrier = threading.Barrier(workers)

    def attempt(service):
        barrier.wait()
        return redeem(service, pin)

    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(attempt, services))


def test_only_one_of_several_concurrent_requests_succeeds(path, clock, pin):
    results = run_together(path, clock, pin)
    assert results.count(Result.ACCEPTED) == 1
    assert results.count(Result.ALREADY_CONSUMED) == 7


def test_concurrent_wrong_pins_are_all_counted(path, clock, pin):
    results = run_together(path, clock, WRONG_PIN)
    assert results.count(Result.WRONG_PIN) == 4
    assert results.count(Result.LOCKED) == 4
