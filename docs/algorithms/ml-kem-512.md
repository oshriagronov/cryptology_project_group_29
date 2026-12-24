# ML-KEM-512 — library choice (Din, D-02)

Status: proposed, pending G-01 (team choice of language and tooling).

## Choice

| Item | Value |
|---|---|
| Algorithm | ML-KEM-512 (NIST FIPS 203), mechanism name `"ML-KEM-512"` |
| Python package | `liboqs-python` 0.17.0 (PyPI) |
| Source | https://github.com/open-quantum-safe/liboqs-python |
| Underlying C library | `liboqs` 0.17.0, https://github.com/open-quantum-safe/liboqs |
| Licenses | MIT (liboqs-python), MIT (liboqs) |
| Python | 3.10 or newer |

Why this library: it is maintained by the Open Quantum Safe project, exposes the final FIPS 203 ML-KEM (not the older round-3 "Kyber512"), and its API maps directly onto our KEM interface. The course topics file asks for an own implementation only where a topic says "own implementation", and ML-KEM-512 for Project 29 is not marked that way, so a documented library is allowed (see roadmap section 1).

## Parameters (ML-KEM-512)

| Value | Size |
|---|---|
| NIST security category | 1 |
| Encapsulation (public) key | 800 bytes |
| Decapsulation (private) key | 1632 bytes |
| Ciphertext | 768 bytes |
| Shared secret | 32 bytes |
| Security notion | IND-CCA2 |

These sizes match FIPS 203 Table 3 and were read from the library itself (`KeyEncapsulation("ML-KEM-512").details`).

## Installing

```
pip install liboqs-python==0.17.0
```

The PyPI package is only the Python wrapper. On first `import oqs`, if liboqs is not found, the wrapper downloads liboqs, builds it with CMake and installs it as a shared library (by default under `~/_oqs`). This needs Git, CMake and a C compiler (gcc, clang or MSVC). Keep the liboqs version equal to the wrapper's major.minor version (0.17.x); `export PYOQS_VERSION=0.17.0` pins it. Alternatively, build liboqs yourself (`cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON`, then build and install) and point `OQS_INSTALL_PATH` at it.

Not added to a dependency manifest yet: the repository has no manifest and the team has not picked the language (G-01). Once Python is agreed, the line for `requirements.txt` is `liboqs-python==0.17.0`.

## How it maps to our KEM interface

| Roadmap interface | liboqs-python call |
|---|---|
| `generateKeyPair()` | `kem = oqs.KeyEncapsulation("ML-KEM-512")`; `pk = kem.generate_keypair()`; `sk = kem.export_secret_key()` |
| `encapsulate(publicKey)` | `ct, ss = oqs.KeyEncapsulation("ML-KEM-512").encap_secret(pk)` |
| `decapsulate(privateKey, ciphertext)` | `ss = oqs.KeyEncapsulation("ML-KEM-512", secret_key=sk).decap_secret(ct)` |

The locker holds `sk`; the phone pins the locker's `pk` (G-04 decides how it is provisioned).

## Quick check run on 2026-12-24

With liboqs-python 0.17.0 and liboqs 0.17.0 on Python 3.13 (Linux):

- `"ML-KEM-512"` is in `oqs.get_enabled_kem_mechanisms()`.
- Key, ciphertext and secret sizes are as in the table above.
- Encapsulate then decapsulate gives the same 32-byte secret.
- Flipping one bit of the ciphertext makes decapsulation return a different secret, not an error (implicit rejection, as FIPS 203 specifies). The handshake's Finished check must catch this, as D-04 notes.

This is a smoke check only. The proper D-03/D-04 tests come with the KEM module.

## Notes for the presentation

- liboqs describes itself as a library for prototyping and evaluating post-quantum cryptography, which fits our educational simulator. We do not claim production security.
- A static, pinned locker KEM key gives no forward secrecy (see roadmap section 8).
