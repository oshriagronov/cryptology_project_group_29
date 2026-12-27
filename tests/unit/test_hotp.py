"""HOTP: RFC 4226 vectors, PIN format and bad input (D-05)."""

import pytest

from pickup import hotp

# RFC 4226, Appendix D: published test seed and the PIN for each counter 0-9.
RFC_SEED = b"12345678901234567890"
RFC_PINS = [
    "755224", "287082", "359152", "969429", "338314",
    "254676", "287922", "162583", "399871", "520489",
]


@pytest.mark.parametrize("counter, pin", list(enumerate(RFC_PINS)))
def test_generate_matches_rfc_vector(counter, pin):
    assert hotp.generate(RFC_SEED, counter) == pin


@pytest.mark.parametrize("counter, pin", list(enumerate(RFC_PINS)))
def test_verify_accepts_rfc_vector(counter, pin):
    assert hotp.verify(RFC_SEED, counter, pin) is True


def test_leading_zeros_are_kept():
    pins = [hotp.generate(RFC_SEED, counter) for counter in range(200)]
    assert all(len(pin) == hotp.PIN_DIGITS for pin in pins)
    counter = next(i for i, pin in enumerate(pins) if pin.startswith("0"))
    assert hotp.verify(RFC_SEED, counter, pins[counter])
    assert not hotp.verify(RFC_SEED, counter, pins[counter].lstrip("0"))


def test_largest_counter_works():
    assert len(hotp.generate(RFC_SEED, 2**64 - 1)) == hotp.PIN_DIGITS


def test_wrong_pin_is_rejected():
    assert hotp.verify(RFC_SEED, 0, "755225") is False


def test_pin_for_another_counter_is_rejected():
    assert hotp.verify(RFC_SEED, 1, RFC_PINS[0]) is False


def test_pin_for_another_seed_is_rejected():
    assert hotp.verify(b"another seed, 20 byt", 0, RFC_PINS[0]) is False


@pytest.mark.parametrize(
    "pin", ["", "75522", "7552240", " 755224", "75522a", "٧٥٥٢٢٤", 755224, b"755224", None]
)
def test_malformed_pin_is_rejected_without_error(pin):
    assert hotp.verify(RFC_SEED, 0, pin) is False


@pytest.mark.parametrize("seed", [b"", b"x" * 15, "12345678901234567890", None])
def test_malformed_seed_raises(seed):
    with pytest.raises(hotp.HotpError):
        hotp.generate(seed, 0)
    with pytest.raises(hotp.HotpError):
        hotp.verify(seed, 0, "755224")


@pytest.mark.parametrize("counter", [-1, 2**64, 1.0, "0", True, None])
def test_malformed_counter_raises(counter):
    with pytest.raises(hotp.HotpError):
        hotp.generate(RFC_SEED, counter)


def test_generated_seeds_are_fresh_and_usable():
    seed = hotp.generate_seed()
    assert len(seed) == hotp.SEED_BYTES == 20
    assert seed != hotp.generate_seed()
    assert hotp.verify(seed, 0, hotp.generate(seed, 0))
