# Milestone 0 verification

CPython 3.12 on macOS with the pinned [requirements](../../requirements.txt).
The build used an isolated virtual environment and a minimal shared liboqs build
with the matching wrapper version. See [setup](../../README.md#development-setup).

| Check | Observed result |
| --- | --- |
| Clean snapshot of origin/main, `python -m pytest -q` | 73 passed before shared changes |
| Updated tree, `python -m pytest -q tests/contracts` | 19 passed |
| Updated tree, `python -m pytest -q` | 92 passed |
| ElGamal textbook probe below | Matched the published signature and verification equation |
| Noekeon/OFB probe below | Matched the first feedback block from Python |

The contracts exercise fragmented and consecutive frames, size limits, early
EOF, wrong version/type, KEM success and implicit rejection, key separation,
invalid session inputs, signed order bytes and one-shot fake delivery.
The real [ML-KEM adapter](../algorithms/ml-kem-512.md) runs alongside the fake
in the same interface test. The shared fixtures model module behavior only.
Real handshake, signature adapters, record protection and pickup integration
have their own Milestone 1 and integration checks.

## Why Python

The shared API can call Din's existing KEM directly. Python includes integer
arithmetic, secrets, hashlib, hmac, struct, sockets and SQLite. This keeps the
demo in one language with no packaging step. For Matan, the simplest runtime
is a direct-key Python implementation following the [Noekeon specification](https://gro.noekeon.org/Noekeon-spec.pdf)
and [OFB §6.4](https://csrc.nist.gov/pubs/sp/800/38/a/final).
Matan owns the final implementation choice and full vectors in M-02.
The external reference below is available for cross-checks.

### ElGamal signature feasibility

Run with Python 3.12 (PSF license, [integer operations](https://docs.python.org/3.12/library/functions.html#pow)).
These tiny integers and identity hash reproduce only
[Handbook of Applied Cryptography, Example 11.65](https://cacr.uwaterloo.ca/hac/about/chap11.pdf#page=32).
Use the [protocol parameters](../protocol.md) for the simulator.

```python
p, g, x, k, h = 2357, 2, 1751, 1529, 1463
y = pow(g, x, p)
r = pow(g, k, p)
s = (h - x * r) * pow(k, -1, p - 1) % (p - 1)
assert (r, s) == (1490, 1777)
assert pow(y, r, p) * pow(r, s, p) % p == pow(g, h, p)
```

### Noekeon/OFB feasibility

This optional probe uses JDK 17, [JPype1 1.6.0](https://pypi.org/project/JPype1/1.6.0/)
(Apache-2.0) and [Bouncy Castle](https://www.bouncycastle.org/licence.html)
(MIT-style license). Run it in a temporary directory with only the
[provider JAR](https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar)
and an isolated environment with JPype1 installed. These tools are outside
the common Python requirements. For a zero IV and zero plaintext the first
full OFB block equals the [direct-key zero block vector](https://github.com/bcgit/bc-java/blob/main/core/src/test/java/org/bouncycastle/crypto/test/NoekeonTest.java).
Later blocks, partial messages and record authentication remain Matan's tests.

```python
import jpype as j

j.startJVM(classpath=["bcprov-jdk18on-1.87.jar"])
crypto = j.JPackage("org").bouncycastle.crypto
ofb = crypto.modes.OFBBlockCipher(crypto.engines.NoekeonEngine(), 128)
key = crypto.params.KeyParameter(bytes(16))
ofb.init(True, crypto.params.ParametersWithIV(key, bytes(16)))
out = j.JArray(j.JByte)(16)
ofb.processBytes(bytes(16), 0, 16, out, 0)
assert bytes(out).hex() == "b1656851699e29fa24b70148503d2dfc"
```
