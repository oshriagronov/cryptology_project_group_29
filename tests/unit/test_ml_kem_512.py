"""ML-KEM-512 provider: NIST vectors, round trips and failure paths (D-03, D-04)."""

import json
from pathlib import Path

import oqs
import pytest

import kem

FIXTURES = Path(__file__).parent.parent / "fixtures"
NIST = json.loads((FIXTURES / "ml_kem_512_nist.json").read_text())


def cases(group):
    return [pytest.param(t, id=f"tc{t['tcId']}") for t in NIST[group]]


def flip_bit(data, index=0):
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


@pytest.fixture(scope="module")
def key_pair():
    return kem.generate_key_pair()


# --- NIST known answers ---
# Our API takes no seeds, so the seeded vectors check the library directly.


@pytest.mark.parametrize("t", cases("keyGen"))
def test_library_keygen_matches_nist(t):
    with oqs.KeyEncapsulation("ML-KEM-512") as lib:
        public_key = lib.generate_keypair_seed(bytes.fromhex(t["d"] + t["z"]))
        assert public_key == bytes.fromhex(t["ek"])
        assert lib.export_secret_key() == bytes.fromhex(t["dk"])


@pytest.mark.parametrize("t", cases("encapsulation"))
def test_library_encapsulation_matches_nist(t):
    with oqs.KeyEncapsulation("ML-KEM-512") as lib:
        result = lib.encap_secret_seed(bytes.fromhex(t["ek"]), bytes.fromhex(t["m"]))
    assert result == (bytes.fromhex(t["c"]), bytes.fromhex(t["k"]))


@pytest.mark.parametrize("t", cases("decapsulation"))
def test_decapsulate_matches_nist(t):
    """Includes modified ciphertexts, whose secret is the implicit-rejection value."""
    secret = kem.decapsulate(bytes.fromhex(t["dk"]), bytes.fromhex(t["c"]))
    assert secret == bytes.fromhex(t["k"])


@pytest.mark.parametrize("t", cases("encapsulationKeyCheck"))
def test_encapsulate_checks_public_key(t):
    public_key = bytes.fromhex(t["ek"])
    if t["testPassed"]:
        kem.encapsulate(public_key)
    else:
        with pytest.raises(kem.KemError):
            kem.encapsulate(public_key)


@pytest.mark.parametrize("t", cases("decapsulationKeyCheck"))
def test_decapsulate_checks_private_key(t):
    private_key = bytes.fromhex(t["dk"])
    ciphertext = bytes(kem.CIPHERTEXT_BYTES)
    if t["testPassed"]:
        kem.decapsulate(private_key, ciphertext)
    else:
        with pytest.raises(kem.KemError):
            kem.decapsulate(private_key, ciphertext)


# --- Behaviour ---


def test_sizes_match_fips_203(key_pair):
    public_key, private_key = key_pair
    ciphertext, secret = kem.encapsulate(public_key)
    assert [len(x) for x in (public_key, private_key, ciphertext, secret)] == [800, 1632, 768, 32]


def test_both_sides_get_the_same_secret(key_pair):
    public_key, private_key = key_pair
    ciphertext, secret = kem.encapsulate(public_key)
    assert kem.decapsulate(private_key, ciphertext) == secret


def test_key_pairs_are_fresh(key_pair):
    other_public, other_private = kem.generate_key_pair()
    assert other_public != key_pair[0]
    assert other_private != key_pair[1]


def test_encapsulations_are_fresh(key_pair):
    first = kem.encapsulate(key_pair[0])
    second = kem.encapsulate(key_pair[0])
    assert first[0] != second[0]
    assert first[1] != second[1]


def test_wrong_private_key_gives_a_different_secret(key_pair):
    ciphertext, secret = kem.encapsulate(key_pair[0])
    _, other_private = kem.generate_key_pair()
    assert kem.decapsulate(other_private, ciphertext) != secret


@pytest.mark.parametrize("index", [0, 400, 767])
def test_altered_ciphertext_gives_a_different_secret_not_an_error(key_pair, index):
    public_key, private_key = key_pair
    ciphertext, secret = kem.encapsulate(public_key)
    altered = kem.decapsulate(private_key, flip_bit(ciphertext, index))
    assert len(altered) == 32
    assert altered != secret


# --- Malformed input ---


BAD_IDS = ["empty", "short", "long", "str", "none"]


def wrong_values(size):
    return [b"", bytes(size - 1), bytes(size + 1), "x" * size, None]


@pytest.mark.parametrize("public_key", wrong_values(800), ids=BAD_IDS)
def test_encapsulate_rejects_malformed_public_key(public_key):
    with pytest.raises(kem.KemError):
        kem.encapsulate(public_key)


@pytest.mark.parametrize("private_key", wrong_values(1632), ids=BAD_IDS)
def test_decapsulate_rejects_malformed_private_key(private_key):
    with pytest.raises(kem.KemError):
        kem.decapsulate(private_key, bytes(768))


@pytest.mark.parametrize("ciphertext", wrong_values(768), ids=BAD_IDS)
def test_decapsulate_rejects_malformed_ciphertext(key_pair, ciphertext):
    with pytest.raises(kem.KemError):
        kem.decapsulate(key_pair[1], ciphertext)


def test_handshake_fixture_is_consistent():
    """The example handed to the handshake track must be a real ML-KEM-512 exchange."""
    example = json.loads((FIXTURES / "ml_kem_512_example.json").read_text())
    secret = kem.decapsulate(
        bytes.fromhex(example["private_key"]), bytes.fromhex(example["ciphertext"])
    )
    assert secret == bytes.fromhex(example["shared_secret"])
