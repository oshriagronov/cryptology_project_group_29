# Agent Instructions — Cryptology Project Group 29

## Project Context

- Course: Data Security and Cryptology, 2027/1.
- Project 29: Smart Parcel Locker Pickup.
- Team: Oshri, Matan, Din.
- Read `roadmap.md` before starting any task. It contains the course requirements, assigned tasks, milestones, and acceptance criteria.
- Read `docs/protocol.md` and the current interface definitions when they exist. They are the implementation contract.
- This is an educational simulation. Do not claim production-grade security or implement physical locker control unless the team explicitly requests it.

## Mandatory Requirements

Do not replace the course-mandated algorithms:

| Component | Algorithm |
|---|---|
| Key establishment | ML-KEM-512 (FIPS 203) |
| Digital signatures | ElGamal signature |
| Symmetric encryption | Noekeon / OFB |
| Session key derivation | HKDF-SHA-256 |
| Key confirmation and record integrity | HMAC-SHA-256 |
| One-time pickup PIN | HOTP (RFC 4226) |

The system must establish a confirmed secure channel before sending application data. The locker must verify the courier's signed pickup order before accepting an authorized, unexpired and unused PIN. Reject modified ciphertext, forged or missing signatures, replayed handshakes and messages, and reused or expired PINs.

ML-KEM-512 is the only key establishment mechanism. Do not add classical or hybrid key exchange, replace ElGamal with another signature scheme, or substitute another cipher or mode.

## Ownership and Parallel Development

| Owner | Modules | Roadmap tasks |
|---|---|---|
| Oshri | `src/handshake/`, `src/signatures/` | O-01 onward |
| Matan | `src/secure_channel/` | M-01 onward |
| Din | `src/kem/`, `src/pickup/` | D-01 onward |
| All | Shared contracts, application wiring, integration tests | G- and I-series |

Follow [the G-06 workflow](roadmap.md#git-workflow-g-06). Use one branch per
task from the latest `main`, named `feature/<lowercase-task-id>-<description>`
(for example, `feature/o-03-elgamal`). The shared setup uses `setup/milestone-0`.
Existing work can finish on its current branch.

- Merge directly into `main` without requiring a pull request. The task owner
  brings the latest `origin/main` into the task branch, resolves conflicts there
  and verifies both sides' intended behavior. Ask affected owners about ambiguous
  conflicts involving their modules or shared contracts.
- Inspect the combined diff and run the [common test command](README.md#development-setup)
  after resolving conflicts and before merging. Merge with `git merge --ff-only <task-branch>`
  on up-to-date `main`. If main advances, sync the task branch again, resolve any
  new conflicts and rerun tests. Never force-push main.

Paths are the proposed structure in the roadmap; follow the actual agreed repository structure if it differs.

- Identify the active team member and assigned task before editing. If either is ambiguous, ask.
- Restrict changes to the assigned module, related tests, and its documentation.
- Treat shared contracts, dependency manifests, application wiring, and another member's code as shared or externally owned. Propose changes and obtain approval before changing them.
- Use interfaces, dependency injection, fixtures and test doubles so each member can work independently.
- Oshri develops against a mock KEM provider and transport.
- Matan develops against injected test session keys.
- Din tests real KEM/HOTP separately and uses fake signature/channel adapters to test pickup authorization.
- Never enable a fake cryptographic provider or test-only secret in a normal execution path.
- Do not implement another member's unfinished module to unblock your task. Use an agreed interface and mock instead.

## Agent Workflow

1. Read the roadmap, applicable instructions, protocol specification, existing implementation and tests.
2. Check the active branch and working tree. Preserve existing user changes.
3. Identify the exact roadmap task ID, dependencies and acceptance criteria.
4. Propose a short implementation plan. Clarify missing decisions rather than inventing shared interfaces or parameters.
5. Implement the smallest coherent change required by the task. Avoid unrelated refactors.
6. Add or update relevant unit, negative and contract tests.
7. Run the appropriate tests and formatting/static checks defined by the project.
8. Update relevant documentation and the task checkbox only after its acceptance criteria are satisfied and verified.
9. Report changed files, exact commands and results, outstanding issues and any assumptions.
10. Do not commit, push, merge, switch branches, or rewrite Git history without explicit authorization.

Do not presume a programming language, framework, dependency manager, crypto provider or test command before the team selects them. Prefer the project's existing tooling once selected. Any new dependency must be justified, approved when shared, versioned and documented.

## Cryptographic Implementation Rules

- Prefer permitted, documented implementations and standard test vectors. Verify the library implements the required algorithm and variant, not merely a similarly named predecessor.
- Record library names, versions, licenses, algorithm parameters and key/IV/tag sizes.
- Use cryptographically secure randomness for real keys, signing nonces and handshake nonces. Deterministic randomness is permitted only in isolated tests.
- Do not log or commit private keys, shared secrets, session keys, HOTP seeds, or real PINs.
- Use the agreed canonical byte encoding for signed and authenticated messages. Never silently change serialization, message fields or transcript boundaries.
- Verify the customer signature, derive session keys with labeled HKDF outputs, and confirm the agreed transcript via Finished before releasing a session for application data.
- Provision trusted public keys according to the shared design. Do not trust replacement keys supplied in unauthenticated messages.
- Use separate keys for encryption, record authentication and Finished, with direction separation according to the agreed specification.
- Noekeon/OFB provides confidentiality, not integrity: follow the agreed Encrypt-then-MAC record format, authenticate the relevant metadata and ciphertext, enforce IV uniqueness per key and verify MACs before releasing plaintext.
- Follow RFC 4226 for HOTP, preserve leading zeroes, enforce expiry separately from the counter, and atomically consume a valid pickup authorization before simulating an open.
- Treat verification failures as failures: never bypass security checks, return unauthenticated plaintext, or allow a failed request to open the locker.
- Do not claim forward secrecy or a fully post-quantum authenticated protocol: the assigned handshake uses a pinned locker KEM key and classical ElGamal signatures.
- If a requirement is unclear or conflicts with the topic-specific message flow, document the question for the team/lecturer rather than changing the protocol alone.

## Tests and Definition of Done

Every implementation task must have reproducible verification appropriate to its scope.

- Use known-answer or standard reference vectors when available; round-trip tests alone are not enough.
- Test valid cases, invalid inputs, boundary conditions and failure paths.
- Test ciphertext/metadata/tag modification, forged or missing signatures, wrong keys, Finished mismatch, replay, expired PINs and single-use authorization at the relevant module boundaries.
- Test the independent module against agreed fixtures and contract tests before integration.
- Use an injectable clock to test expiration without sleeping. Exercise concurrent redemption and persistent consumption state for pickup authorization.
- Never delete, skip, weaken or alter existing tests simply to make an implementation pass.
- Report tests actually executed. Clearly distinguish untested behavior from passing results.

A task is complete only when its roadmap acceptance criteria are met, appropriate tests pass, relevant documentation is updated, and module contracts remain compatible.

## Documentation and Learning

This course ends with a project presentation and questions from the lecturers, not a final exam. The team must understand the implementation, not merely generate working code.

For significant changes:
- Explain the algorithm, its role in the protocol, inputs/outputs, key sizes and security properties.
- Explain the design decision and any limitations or assumptions.
- Include relevant authoritative specifications and implementation references.
- Document test cases and actual results in the relevant report notes.
- Keep explanations concise and understandable to a software engineering student.
- Highlight concepts that a lecturer may ask about when reviewing the project.

Keep `roadmap.md` as the task tracker; keep `docs/protocol.md` as the agreed technical contract. Do not create conflicting task lists or protocol specifications.

## References

- Course workbook: Crypto_Topics_2027 (5) (1).xlsx — Topics 2027, Project 29, and Requirements 1–8.
- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- RFC 5869 (HKDF): https://www.rfc-editor.org/info/rfc5869/
- RFC 4226 (HOTP): https://www.rfc-editor.org/rfc/rfc4226.html
- NIST block cipher modes: https://csrc.nist.gov/projects/block-cipher-techniques/bcm/current-modes
