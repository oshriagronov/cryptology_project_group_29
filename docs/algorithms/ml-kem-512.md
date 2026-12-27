# ML-KEM-512: theory, library and module (Din, D-01 to D-04)

Status: implemented in `src/kem/`. The interface is the agreed `Kem` in [`src/contracts/__init__.py`](../../src/contracts/__init__.py), described in the [protocol](../protocol.md#module-boundaries). It is not connected to the handshake yet (I-01).

## What it does

A KEM (key encapsulation mechanism) lets two sides agree on a secret using one public key. The phone does not choose the secret and encrypt it: encapsulation produces both the secret and the ciphertext that carries it.

1. **Key generation (locker, once).** Pick a random matrix A and small secret vectors s and e, and compute t = A·s + e. The public key is t and the 32-byte seed of A. The private key holds s.
2. **Encapsulation (phone, every handshake).** Pick a random 32-byte m. Hash m with the hash of the public key to get the shared secret K and the encryption randomness r. Encrypt m under the public key with r. The result is the ciphertext.
3. **Decapsulation (locker, every handshake).** Decrypt the ciphertext to m', derive K' and r' the same way, and encrypt m' again. If the result equals the received ciphertext, return K'. If not, return a pseudorandom secret made from the private seed z and the ciphertext. This is **implicit rejection**.

- **Why it is hard to break:** finding s from A and t is the Module Learning With Errors problem. The small error e hides s, and no efficient classical or quantum attack is known. Shor's algorithm breaks RSA and Diffie-Hellman but does not apply here.
- **Why it encrypts again:** an attacker could otherwise send crafted ciphertexts and learn s from how the locker reacts. This check gives IND-CCA2 security, meaning safety even when the attacker can have other ciphertexts decapsulated.
- **What it does not do:** it does not say who encapsulated. The customer's signature does that, and Finished confirms that both sides hold the same secret.

## Choice

| Item | Value |
|---|---|
| Algorithm | ML-KEM-512 (NIST FIPS 203), mechanism name `"ML-KEM-512"` |
| Python package | `liboqs-python` 0.17.0 (PyPI) |
| Source | https://github.com/open-quantum-safe/liboqs-python |
| Underlying C library | `liboqs` 0.17.0, https://github.com/open-quantum-safe/liboqs |
| Licenses | MIT (liboqs-python), MIT (liboqs) |
| Python | the package needs 3.10 or newer; the project uses 3.12 |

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
| Ring and modulus | polynomials with n = 256 coefficients, modulo q = 3329 |
| Module rank | k = 2 (768 uses 3, 1024 uses 4) |
| Noise and compression | η1 = 3, η2 = 2, du = 10, dv = 4 |

The sizes match [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) Table 3 and were read from the library itself (`KeyEncapsulation("ML-KEM-512").details`).

## Installing

Needs Git, CMake and a C compiler. Run from the repository root (Linux/macOS).

1. Build liboqs with ML-KEM-512 only (seconds, instead of many minutes for every algorithm):

   ```
   git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs /tmp/liboqs
   cmake -S /tmp/liboqs -B /tmp/liboqs/build -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
     -DOQS_MINIMAL_BUILD="KEM_ml_kem_512" -DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
   cmake --build /tmp/liboqs/build --parallel 4
   cmake --install /tmp/liboqs/build
   ```

2. Create the virtual environment (gitignored) and install the packages:

   ```
   python3.12 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```

Do step 1 first. The wrapper looks for liboqs in `~/_oqs` (or `OQS_INSTALL_PATH`). If it finds none, the first `import oqs` downloads and builds all of liboqs. Keep the liboqs and wrapper versions equal.

## How it maps to our KEM interface

| Roadmap interface | liboqs-python call |
|---|---|
| `generateKeyPair()` | `kem = oqs.KeyEncapsulation("ML-KEM-512")`; `pk = kem.generate_keypair()`; `sk = kem.export_secret_key()` |
| `encapsulate(publicKey)` | `ct, ss = oqs.KeyEncapsulation("ML-KEM-512").encap_secret(pk)` |
| `decapsulate(privateKey, ciphertext)` | `ss = oqs.KeyEncapsulation("ML-KEM-512", secret_key=sk).decap_secret(ct)` |

## Module API (`src/kem/`)

**For other modules and agents.** Pass the module itself as the `Kem` argument of `establish_session`: `import kem`, then `kem=kem`. The handshake uses only the first three functions below. It must turn `KemError` into a failed connection, and verify the customer signature before calling `decapsulate`.

Import with `import kem`. `src/` must be on the Python path: pytest does this through `pytest.ini`; for a script, run `PYTHONPATH=src .venv/bin/python script.py`.

### Functions

| Function | Returns | Used by |
|---|---|---|
| `generate_key_pair()` | `(public_key, private_key)` | locker, once at setup |
| `encapsulate(public_key)` | `(ciphertext, shared_secret)` | phone, every handshake |
| `decapsulate(private_key, ciphertext)` | `shared_secret` | locker, every handshake |
| `save_private_key(path, private_key)` | `None` | locker, once at setup |
| `load_private_key(path)` | `private_key` | locker, at startup |
| `save_public_key(path, public_key)` | `None` | setup, to provision the phone |
| `load_public_key(path)` | `public_key` | phone, at startup |

`path` is a `str` or `Path`.

### Byte formats

Every value is a Python `bytes` object of fixed size, in the standard FIPS 203 encoding. There is no header, length prefix, hex, Base64 or PEM. `bytearray` and `str` are rejected.

| Value | Size | Constant | Layout (concatenated) | Secret? |
|---|---|---|---|---|
| Public key | 800 | `kem.PUBLIC_KEY_BYTES` | encoded vector t (768), seed rho (32) | no |
| Private key | 1632 | `kem.PRIVATE_KEY_BYTES` | encoded vector s (768), public key (800), SHA3-256 of public key (32), rejection seed z (32) | **yes** |
| Ciphertext | 768 | `kem.CIPHERTEXT_BYTES` | compressed vector u (640), compressed v (128) | no |
| Shared secret | 32 | `kem.SHARED_SECRET_BYTES` | 32 uniform bytes | **yes** |

Callers should treat all four as opaque and not parse them. Key files hold exactly these bytes. On the wire only the ciphertext is sent; because its size is fixed, it has no length field: it is the first 768 bytes of the customer's [A frame](../protocol.md#handshake). The JSON test fixtures store hex only because JSON cannot hold bytes: convert with `bytes.fromhex(...)`.

### Example

```python
import kem

# Setup, once: the locker creates its key pair; the phone receives locker.pub.
public_key, private_key = kem.generate_key_pair()
kem.save_private_key(".secrets/locker.key", private_key)
kem.save_public_key(".secrets/locker.pub", public_key)

# Phone: encapsulate to the pinned key, then send ciphertext to the locker.
pinned_key = kem.load_public_key(".secrets/locker.pub")
ciphertext, phone_secret = kem.encapsulate(pinned_key)

# Locker: verify the customer's signature first, then decapsulate.
try:
    locker_secret = kem.decapsulate(kem.load_private_key(".secrets/locker.key"), ciphertext)
except kem.KemError:
    raise SystemExit("malformed ciphertext or key: abort the handshake")

assert phone_secret == locker_secret  # demo only: real peers compare through Finished
```

Do not use the shared secret directly as an encryption or MAC key. Pass it to HKDF-SHA-256 with Na and Nb, as the protocol requires. Never log or send it.

### Errors

| Situation | Result |
|---|---|
| Wrong type or size | `KemError` |
| Key of the right size that fails the FIPS 203 key checks | `KemError` |
| Altered ciphertext of the right size, or the wrong private key | **no error**: an unrelated 32-byte secret (implicit rejection). Finished must catch the mismatch |
| Saving to a path that already exists | `FileExistsError` |
| Loading a missing file | `FileNotFoundError` |

**Key handling.** The locker generates one key pair and keeps the private key in a file, for example `.secrets/locker.key` (gitignored). On Linux/macOS the file is created with mode 0600; Windows does not enforce this mode. The phone gets the public key file in advance and pins it; a key received in a message must never replace it. Saving refuses to overwrite an existing file. The file reaches the phone in an [offline setup step](../protocol.md#trust-and-key-provisioning).

**For the handshake track.** `tests/fixtures/ml_kem_512_example.json` holds one consistent public key, private key, ciphertext and shared secret (hex) for a fake KEM provider. It is a public NIST vector: tests only.

## Tests

Run on 2026-12-27 with Python 3.12.12, liboqs 0.17.0 (minimal build) and liboqs-python 0.17.0 on Linux:

```sh
.venv/bin/python -m pytest -q tests/unit/test_ml_kem_512.py tests/unit/test_kem_keystore.py
```

Result: 73 passed. The shared [interface test](../../tests/contracts/test_contracts.py) also runs this module next to the fake KEM.

| Tested | How |
|---|---|
| Key generation and encapsulation match NIST | 5 + 5 ACVP vectors, run on the library directly because our API takes no seeds |
| Decapsulation matches NIST | 10 ACVP vectors through our API, including modified ciphertexts |
| Invalid public and private keys rejected | 10 + 10 ACVP key-check vectors through our API |
| Same secret on both sides; fresh keys and encapsulations | round-trip tests |
| Wrong private key or altered ciphertext | gives a different secret, no error |
| Malformed input | empty, short, long, wrong type: `KemError` |
| Key files | reload, 0600 mode, no overwrite, swapped or truncated keys rejected |

The vectors in `tests/fixtures/ml_kem_512_nist.json` are the ML-KEM-512 subset of the [NIST ACVP-Server files](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). Not tested yet: detection of a mismatched secret by Finished, which belongs to integration (I-01).

## Notes for the presentation

- liboqs describes itself as a library for prototyping and evaluating post-quantum cryptography, which fits our educational simulator. We do not claim production security.
- A static, pinned locker KEM key gives no forward secrecy (see roadmap section 8).
