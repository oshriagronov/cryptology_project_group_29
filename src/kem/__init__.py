"""ML-KEM-512 key establishment for the parcel locker.

Pass this module itself as the `Kem` of the shared contracts:

generate_key_pair() -> (public_key, private_key)
encapsulate(public_key) -> (ciphertext, shared_secret)    on the phone
decapsulate(private_key, ciphertext) -> shared_secret     on the locker

An altered ciphertext gives a different secret, not an error. Byte sizes, errors
and an example: docs/algorithms/ml-kem-512.md.
"""

from .keystore import load_private_key, load_public_key, save_private_key, save_public_key
from .ml_kem_512 import (
    CIPHERTEXT_BYTES,
    PRIVATE_KEY_BYTES,
    PUBLIC_KEY_BYTES,
    SHARED_SECRET_BYTES,
    KemError,
    decapsulate,
    encapsulate,
    generate_key_pair,
)

__all__ = [
    "CIPHERTEXT_BYTES",
    "PRIVATE_KEY_BYTES",
    "PUBLIC_KEY_BYTES",
    "SHARED_SECRET_BYTES",
    "KemError",
    "decapsulate",
    "encapsulate",
    "generate_key_pair",
    "load_private_key",
    "load_public_key",
    "save_private_key",
    "save_public_key",
]
