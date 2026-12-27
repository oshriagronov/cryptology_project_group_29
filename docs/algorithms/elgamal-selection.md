# O-02 · ElGamal implementation decision

Use **classic ElGamal signatures in CPython 3.12** for both the customer
and the courier. Implement the [Signatures interface](../../src/contracts/__init__.py)
in `src/signatures/` in O-03. The [roadmap](../../roadmap.md#4-milestone-1--independent-development-parallel)
allows a documented educational implementation. The [v1 protocol](../protocol.md#trust-and-key-provisioning)
fixes the parameters, encoding and randomness source. ML-KEM-512 handles key
establishment independently.

## Why this fits

Follow the [Handbook of Applied Cryptography, algorithms 11.63 and 11.64](https://cacr.uwaterloo.ca/hac/about/chap11.pdf#page=31).
The standard library supplies the arithmetic, hashing and randomness. Our
adapter owns the signature equations, range checks and byte encoding. This
keeps the algorithm visible for the course demonstration and adds no dependency.
[PyCryptodome's ElGamal class](https://github.com/Legrandin/pycryptodome/blob/master/lib/Crypto/PublicKey/ElGamal.py)
raises `NotImplementedError` from its public signing and verification methods.

The local checks used CPython 3.12.16 under the [PSF License Version 2](https://docs.python.org/3.12/license.html).
Python integer operations have no constant-time guarantee. This choice is for
the course simulator. ElGamal provides classical authentication.

## Implementation choices for O-03

| Item | Decision |
| --- | --- |
| Parameters | Support one 2048-bit prime p from [RFC 3526 §3](https://www.rfc-editor.org/rfc/rfc3526#section-3). Use the project's g = p−2 and q = (p−1)/2. Only the prime comes from the RFC. |
| Keys | Draw x with `1 + secrets.randbelow(p-2)`, resampling q. Compute y = g^x mod p. Encode each as a 256-byte unsigned big-endian integer. Use independent customer and courier key pairs. |
| Message | Hash the exact domain-prefixed bytes supplied by the caller once with [SHA-256](https://docs.python.org/3.12/library/hashlib.html#hashlib.sha256). Interpret the digest as an unsigned big-endian integer. |
| Signing randomness | Draw a new secret k for every signature with [secrets.randbelow](https://docs.python.org/3.12/library/secrets.html#secrets.randbelow) plus one using the same bound as x. Resample until gcd(k, p−1) = 1 so [pow(k, −1, p−1)](https://docs.python.org/3.12/library/functions.html#pow) exists. Restart with a fresh k if s = 0. Never log or persist k. |
| Signature | Encode r followed by s as two unsigned big-endian 256-byte fields, retaining leading zeroes. Verification returns False on missing or malformed signatures, including lengths other than 512 bytes or values outside 1 ≤ r < p and 1 ≤ s < p−1. |

## Reproduce the selection checks

Run this block with Python 3.12. The hexadecimal constant is the group 14
prime. Since p is a safe prime, the two power checks rule out orders dividing
2 or q, leaving order 2q for g.

```python
from hashlib import sha256
from math import gcd
from secrets import randbelow

p = int("".join("""
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
""".split()), 16)
q = (p - 1) // 2
g = p - 2
assert p.bit_length() == 2048
assert pow(g, 2, p) != 1 and pow(g, q, p) == p - 1
assert len(p.to_bytes(256, "big")) == 256
assert len(sha256(b"abc").digest()) == 32

for _ in range(16):
    k = 1 + randbelow(p - 2)
    while gcd(k, p - 1) != 1:
        k = 1 + randbelow(p - 2)
    assert 1 <= k <= p - 2
    assert k * pow(k, -1, p - 1) % (p - 1) == 1
```

The block passed on CPython 3.12.16. The 16 draws check range and invertibility.
The randomness guarantee comes from the operating system through Python's
`secrets` API. The [Milestone 0 example](../test-results/setup.md#elgamal-signature-feasibility)
checks the textbook arithmetic separately. O-03 will test the actual adapter
with valid signatures, modified messages, wrong keys and malformed encodings.

From the repository root, the following commands reproduced both examples
and ran the existing suite. Both examples passed and pytest reported 186 passed.

```sh
awk '/^```python$/{block=1; next} block && /^```$/{exit} block' docs/algorithms/elgamal-selection.md | .venv/bin/python
awk '/^```python$/{block=1; next} block && /^```$/{exit} block' docs/test-results/setup.md | .venv/bin/python
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```
