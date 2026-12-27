"""ML-KEM-512 (FIPS 203) through liboqs. Keys, ciphertexts and secrets are raw bytes."""

import oqs

ALGORITHM = "ML-KEM-512"

# FIPS 203, Table 3.
PUBLIC_KEY_BYTES = 800
PRIVATE_KEY_BYTES = 1632
CIPHERTEXT_BYTES = 768
SHARED_SECRET_BYTES = 32


class KemError(Exception):
    """A key or ciphertext is malformed, or the KEM operation failed."""


def check_bytes(name: str, value: bytes, size: int) -> None:
    if not isinstance(value, bytes):
        raise KemError(f"{name} must be bytes, got {type(value).__name__}")
    if len(value) != size:
        raise KemError(f"{name} must be {size} bytes, got {len(value)}")


def generate_key_pair() -> tuple[bytes, bytes]:
    """Return a fresh (public_key, private_key)."""
    with oqs.KeyEncapsulation(ALGORITHM) as kem:
        try:
            public_key = kem.generate_keypair()
        except RuntimeError as error:
            raise KemError("key generation failed") from error
        return public_key, kem.export_secret_key()


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Return a fresh (ciphertext, shared_secret) for the holder of the private key.

    liboqs also runs the FIPS 203 check that the public key is well formed.
    """
    check_bytes("public key", public_key, PUBLIC_KEY_BYTES)
    with oqs.KeyEncapsulation(ALGORITHM) as kem:
        try:
            return kem.encap_secret(public_key)
        except RuntimeError as error:
            raise KemError("encapsulation failed: invalid public key") from error


def decapsulate(private_key: bytes, ciphertext: bytes) -> bytes:
    """Return the shared secret.

    An altered ciphertext of the right size does not raise. FIPS 203 returns an
    unrelated secret instead (implicit rejection), so the caller must confirm
    the key with Finished before trusting it.
    """
    check_bytes("private key", private_key, PRIVATE_KEY_BYTES)
    check_bytes("ciphertext", ciphertext, CIPHERTEXT_BYTES)
    with oqs.KeyEncapsulation(ALGORITHM, secret_key=private_key) as kem:
        try:
            return kem.decap_secret(ciphertext)
        except RuntimeError as error:
            raise KemError("decapsulation failed: invalid private key") from error
