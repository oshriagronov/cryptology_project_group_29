# Smart Parcel Locker Pickup

Group 29 course project for Data Security and Cryptology (2027/1). An educational simulator of a customer collecting a parcel with a one-time PIN over a secure channel.

## Pickup flow

1. The customer's phone and the locker establish a session and confirm their keys before exchanging application data.
2. The phone sends the PIN and the courier-signed pickup order over the protected channel.
3. The locker verifies the courier's signature and checks that the PIN is authorized, unexpired, and unused. It consumes the authorization before simulating an open.

The demonstration will cover a successful pickup and rejection of modified records, missing or invalid signatures, replayed handshakes and messages, and expired or reused PINs.

## Required algorithms

| Purpose | Algorithm |
| --- | --- |
| Key establishment | ML-KEM-512 (FIPS 203) |
| Customer and courier signatures | ElGamal signature |
| Application data encryption | Noekeon in OFB mode |
| Session key derivation | HKDF-SHA-256 |
| Key confirmation and record integrity | HMAC-SHA-256 |
| One-time pickup PIN generation | HOTP (RFC 4226) |

## Team

| Member | Area |
| --- | --- |
| Oshri | Handshake and digital signatures |
| Matan | Symmetric encryption and secure records |
| Din | ML-KEM and pickup authorization |

## Development setup

Use CPython 3.12, venv, pip and pytest. Both CLI processes use the same source
tree. Run commands from the repository root. For the current local environment
with liboqs installed under `.venv/native`, run this command.

```sh
OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q
```

For a fresh checkout, first build the pinned native
library using [Din's installation steps](docs/algorithms/ml-kem-512.md#installing).
Then run the following commands on macOS or Linux.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

With a different native installation directory, set `OQS_INSTALL_PATH` to that
prefix before running pytest. For a quick shared check, append `tests/contracts`
to the test command. Pytest adds `src/` to the import path. For local scripts
use `PYTHONPATH=src .venv/bin/python path/to/script.py`.

## Working together

Use [one branch per task](roadmap.md#git-workflow-g-06) from the latest `main`.
The task owner brings `origin/main` into the task branch, resolves conflicts,
checks the diff and runs the full suite before merging directly into `main`.
Pull requests are optional. Agree on shared changes with affected owners
before editing the protocol, interfaces or fixtures.

- [Protocol and module boundaries](docs/protocol.md)
- Module interfaces: [ML-KEM](docs/algorithms/ml-kem-512.md#module-api-srckem), [pickup and locker authorization](docs/algorithms/hotp.md#api)
- [Stack verification and test evidence](docs/test-results/setup.md)
- [Contributor instructions](AGENTS.md)
