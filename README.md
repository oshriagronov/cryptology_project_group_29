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

## Project status

The project is in shared setup. The team has yet to select the language, tooling, and build and test commands.

- [Roadmap](roadmap.md) for milestones, assignments, and acceptance criteria.
- [Contributor instructions](AGENTS.md) for module ownership, implementation rules, and verification expectations.
