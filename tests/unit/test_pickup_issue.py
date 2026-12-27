"""Issuing pickups: order binding, counters and state on disk (D-06)."""

import dataclasses
import logging

import pytest

from contracts.wire import encode_id
from pickup import HotpError, PickupError, PickupService, State, hotp

SEED = b"12345678901234567890"  # RFC 4226 test seed
NOW = 1_800_000_000


@pytest.fixture
def path(tmp_path):
    return tmp_path / "pickups.db"


@pytest.fixture
def service(path):
    return PickupService(path, clock=lambda: NOW)


def issue(service, order_id="order-1", customer_id="alice", locker_id="locker-1", **kwargs):
    return service.issue_pickup(order_id, customer_id, locker_id, "parcel-1", SEED, **kwargs)


def test_order_is_bound_to_its_ids_and_starts_unused(service):
    order, _ = issue(service)
    assert (order.order_id, order.customer_id, order.locker_id, order.parcel_id) == (
        "order-1", "alice", "locker-1", "parcel-1",
    )
    assert order.state is State.UNUSED
    assert order.failed_attempts == 0


def test_order_is_valid_for_24_hours_by_default(service):
    order, _ = issue(service)
    assert (order.issued_at, order.expires_at) == (NOW, NOW + 24 * 60 * 60)


def test_validity_can_be_changed(service):
    order, _ = issue(service, validity_seconds=60)
    assert order.expires_at == NOW + 60


def test_pin_is_the_hotp_value_for_the_order_counter(service):
    order, pin = issue(service)
    assert pin == hotp.generate(SEED, order.counter)


def test_counter_is_never_reused_for_a_customer_and_locker(service, path):
    counters = [issue(service, f"order-{i}")[0].counter for i in range(3)]
    reopened = PickupService(path, clock=lambda: NOW)
    counters.append(issue(reopened, "order-3")[0].counter)
    assert counters == [0, 1, 2, 3]


def test_each_customer_and_locker_pair_has_its_own_counter(service):
    issue(service, "order-1")
    assert issue(service, "order-2", customer_id="bob")[0].counter == 0
    assert issue(service, "order-3", locker_id="locker-2")[0].counter == 0


def test_duplicate_order_id_is_refused_and_keeps_the_first(service):
    first, _ = issue(service)
    with pytest.raises(PickupError):
        issue(service, customer_id="bob")
    assert service.get_order("order-1") == first


def test_order_survives_restart(service, path):
    order, _ = issue(service)
    assert PickupService(path, clock=lambda: NOW).get_order("order-1") == order


def test_unknown_order_is_none(service):
    assert service.get_order("missing") is None


def test_pin_and_seed_are_not_stored_or_logged(service, path, caplog):
    caplog.set_level(logging.DEBUG)
    order, pin = issue(service)
    stored = b"".join(file.read_bytes() for file in path.parent.iterdir())
    assert b"order-1" in stored  # the order really is in these files
    for secret in (pin.encode(), SEED, SEED.hex().encode()):
        assert secret not in stored
    assert pin not in map(str, dataclasses.astuple(order))
    assert pin not in caplog.text


@pytest.mark.parametrize("field", ["order_id", "customer_id", "locker_id", "parcel_id"])
@pytest.mark.parametrize("value", ["", None, 7])
def test_malformed_id_is_refused(service, field, value):
    ids = dict(order_id="o", customer_id="c", locker_id="l", parcel_id="p") | {field: value}
    with pytest.raises(PickupError):
        service.issue_pickup(**ids, seed=SEED)


@pytest.mark.parametrize("field", ["order_id", "customer_id", "locker_id", "parcel_id"])
@pytest.mark.parametrize(
    "value",
    ["a" * 256, "\u05d0" * 128, "\ud800"],
    ids=["256 ASCII bytes", "128 characters in 256 bytes", "not valid UTF-8"],
)
def test_id_that_cannot_be_signed_is_refused_and_saves_nothing(service, field, value):
    ids = dict(order_id="o", customer_id="c", locker_id="l", parcel_id="p")
    with pytest.raises(PickupError):
        service.issue_pickup(**ids | {field: value}, seed=SEED)
    assert service.get_order("o") is None
    assert service.issue_pickup(**ids, seed=SEED)[0].counter == 0


@pytest.mark.parametrize("field", ["order_id", "customer_id", "locker_id", "parcel_id"])
@pytest.mark.parametrize(
    "value",
    ["a" * 255, "\u05d0" * 127 + "a"],
    ids=["255 ASCII bytes", "128 characters in 255 bytes"],
)
def test_id_of_exactly_255_bytes_is_issued_and_can_be_encoded(service, field, value):
    ids = dict(order_id="o", customer_id="c", locker_id="l", parcel_id="p") | {field: value}
    order, _ = service.issue_pickup(**ids, seed=SEED)
    assert service.get_order(ids["order_id"]) == order
    assert encode_id(getattr(order, field)) == b"\xff" + value.encode()


@pytest.mark.parametrize("validity", [0, -1, 1.5, True, None, 2**63, 2**64])
def test_malformed_validity_is_refused(service, validity):
    with pytest.raises(PickupError):
        issue(service, validity_seconds=validity)


def test_bad_seed_saves_nothing(service):
    with pytest.raises(HotpError):
        service.issue_pickup("order-1", "alice", "locker-1", "parcel-1", b"short")
    assert service.get_order("order-1") is None
    assert issue(service)[0].counter == 0


@pytest.mark.parametrize("now", [NOW + 0.5, -1, None])
def test_clock_that_gives_an_unsignable_time_is_refused_and_saves_nothing(path, now):
    # The courier signs issued_at as an unsigned integer, so time.time itself is not a valid clock.
    service = PickupService(path, clock=lambda: now)
    with pytest.raises(PickupError):
        issue(service)
    assert service.get_order("order-1") is None


def test_latest_expiry_that_can_be_stored_is_issued(service):
    order, _ = issue(service, validity_seconds=2**63 - 1 - NOW)
    assert service.get_order("order-1") == order
