feature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-testsfeature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-testsfeature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-testsfeature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-testsfeature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-testsfeature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-testsfeature/m-03-noekeon-ofb
feature/m-05-encrypt-then-mac
feature/m-06-record-replay
feature/m-08-secure-channel-tests# Project Roadmap — Group 29: Smart Parcel Locker Pickup

**Course:** Data Security and Cryptology, 2027/1  
**Team:** Oshri, Matan, Din  
**Goal:** Develop three independent modules in parallel, validate each module, and then integrate a working secure parcel locker simulator.

## 1. Course Requirements

A customer opens a parcel locker with a one-time PIN transmitted through a secure channel. The locker must verify the courier's signature on the pickup order before opening.

| Component | Required algorithm | Owner |
|---|---|---|
| Secure handshake and key confirmation | HKDF-SHA-256, HMAC | Oshri |
| Digital signatures | ElGamal signature | Oshri |
| Symmetric encryption | Noekeon / OFB | Matan |
| Post-quantum key establishment | ML-KEM-512 (Kyber) | Din |
| PIN authentication | HOTP (RFC 4226) | Din |
| Three-person team extra task | Single-use, time-limited PINs; reject replay | Din |

Requirements and constraints:
- Complete the handshake before exchanging any application data.
- ML-KEM-512 is the only key establishment algorithm. Do not introduce a classical or hybrid key exchange.
- Use ElGamal for signing, not key establishment.
- Encrypt all application data using Noekeon/OFB. Supporting hashes, HMAC and HKDF are allowed.
- Demonstrate rejection of modified ciphertext, missing/forged signatures and replayed handshakes/messages.
- Produce two communicating programs (or client and server), with a simple CLI or GUI, a report, and a short presentation with a live demonstration.
- Library implementations are allowed for our assigned algorithms. Document the source, version, license and parameters.
- Treat this as an academic simulator, not a production-ready lock.

## 2. Milestone 0 — Shared Setup and Contracts

[Setup and test evidence](docs/test-results/setup.md) · [Shared protocol](docs/protocol.md)

G-07 was confirmed by the lecturer as reported by Oshri. The customer signs
and the locker proves possession of the pinned KEM private key through Finished.

- [x] G-01: Choose the language, runtime, build/test tools and repository structure. Verify compatible implementations of all three required algorithms before committing to the stack.
- [x] G-02: Define module interfaces, common types, error behavior, deterministic serialization and message framing. Record decisions in docs/protocol.md.
- [x] G-03: Agree on key sizes, key provisioning, session key derivation and direction-specific encryption/MAC keys, IV rules, authenticated record format, and replay state.
- [x] G-04: Agree on the pickup order fields, trusted customer/courier verification keys, trusted pinned locker ML-KEM public key, PIN provisioning mechanism, validity interval and persistent usage state.
- [x] G-05: Create shared interfaces, fake providers and deterministic test-only fixtures. Never use test providers or fixture keys in normal execution.
- [x] G-06: Use one branch per task, the common test command and direct merges to main. Each owner resolves conflicts and reruns tests before merging.
- [x] G-07: Confirm the interpretation of mutual authentication with the lecturer if needed. The specific topic signs the customer transcript and uses a pinned locker KEM key and Finished to authenticate the locker, while general requirements mention signatures for party authentication.

### Git workflow (G-06)

1. Start each task from an up-to-date `main`. Use one branch per task, such as
   `feature/o-03-elgamal` or `feature/m-03-noekeon-ofb`. The initial shared
   setup uses `setup/milestone-0`. Existing work may finish on its current branch.
2. Before merging, bring the latest `origin/main` into the task branch. The task
   owner resolves conflicts there, preserves teammates' changes, checks the diff
   and runs the [full test suite](README.md#development-setup).
3. Merge the tested task directly into an up-to-date `main` with a fast-forward
   merge. No pull request is required. If `main` advances, repeat step 2 against
   the new tip before retrying. Never force-push shared history.
4. Agree on shared interface changes with affected owners before editing.
   Record the agreement in the protocol and update the contract tests together.

### Python repository structure

```
roadmap.md
README.md
docs/
  protocol.md
  algorithms/
  test-results/
src/
  contracts/
  handshake/         # Oshri
  signatures/        # Oshri
  secure_channel/    # Matan
  kem/               # Din
  pickup/            # Din
  app/               # Shared integration
tests/
  fixtures/
  unit/
  contracts/
  integration/
```

### Shared interfaces

The [protocol](docs/protocol.md) defines the byte layout, error behavior and
state transitions. The [Python contracts](src/contracts/__init__.py) define
the module APIs. Use [the test fixtures](tests/contracts/conftest.py) for
independent development.

## 3. Required Protocol Flow

The exact byte encoding and transcript boundaries are fixed in the shared specification before coding.

```mermaid
sequenceDiagram
    participant P as Customer phone
    participant L as Parcel locker
    Note over P,L: Pre-provision trusted keys
    P->>L: Hello, fresh Na
    P->>L: ML-KEM ciphertext + ElGamal signature over transcript so far
    Note over L: Verify signature, decapsulate
    L->>P: Fresh Nb
    Note over P,L: Derive keys with HKDF-SHA-256(secret, Na, Nb)
    P->>L: HMAC Finished
    L->>P: HMAC Finished
    Note over P,L: Secure channel established
    P->>L: Protected order ID, courier signature and PIN
    Note over L: Verify record and order, validate and consume PIN
    L->>P: Protected pickup result
```

The customer's signature binds the preceding messages and its KEM ciphertext (Nb is generated afterward). Finished must bind the full agreed pre-Finished transcript and distinguish the parties. The courier signs the application order separately. Do not send application data until key confirmation succeeds.

## 4. Milestone 1 — Independent Development (Parallel)

### Track A — Oshri: Handshake & Digital Signatures

Example task branch: `feature/o-03-elgamal`

- [x] O-01: Study and document the required [handshake and ElGamal signature scheme](docs/algorithms/handshake-elgamal.md).
- [x] O-02: Select a suitable ElGamal signature implementation or documented educational implementation. Verify parameters, secure signing randomness, and supported key sizes. [Decision and checks](docs/algorithms/elgamal-selection.md)
- [x] O-03: Implement key generation, signing and signature verification using the agreed adapter. [Implementation and test results](docs/algorithms/elgamal.md)
- [x] O-04: Implement canonical handshake message serialization, fresh secure nonces (Na/Nb), transcript tracking and a strict handshake state machine. [Walkthrough and test results](docs/algorithms/handshake-state.md)
- [x] O-05: Implement the customer and locker handshake steps, calling the KEM interface through a mock ML-KEM provider initially. Locker verifies the customer signature before decapsulation. [Exchange and test results](docs/algorithms/handshake-exchange.md)
- [x] O-06: Implement HKDF-SHA-256; derive separately labeled directional encryption, MAC and Finished keys. Test complementary key agreement between both peers. [Key schedule and test results](docs/algorithms/handshake-keys.md)
- [x] O-07: Implement HMAC Finished verification, key confirmation and failure handling. Reject application traffic before handshake completion. [Finished and test results](docs/algorithms/handshake-finished.md)
- [x] O-08: Implement courier order signing and verification using separate courier signing keys and trusted public keys. Provide Din with canonical order fixtures and a test signature verifier. [Courier API, fixtures and test results](docs/algorithms/courier-orders.md)
- [x] O-09: Implement handshake replay protection and reject malformed, reordered or unexpected handshake messages. [Persistent reservations and test results](docs/algorithms/handshake-replay.md)
- [x] O-10: Add independent unit and mock transport tests: valid signature, altered message, missing/forged signature, invalid state, replayed handshake, incorrect shared secret and invalid Finished. [Test cases and results](docs/test-results/handshake.md)
- [x] O-11: Document API, algorithm theory, parameters, source, key sizes, handshake diagram, test instructions and results. [Handshake and signature guide](docs/algorithms/handshake.md)

**Independent development:** Use a fake KEM provider and mock transport; no need to wait for Din's KEM implementation or Matan's channel.

**Definition of done:** Both mocked peers complete a valid handshake with matching complementary keys. Invalid signatures, mismatched Finished and replayed handshakes fail closed; courier signing and verification pass contract tests.

### Track B — Matan: Symmetric Encryption & Secure Records

Example task branch: `feature/m-03-noekeon-ofb`

- [x] M-01: Study Noekeon and OFB mode; document the selected cipher variant, block/key/IV sizes and limitations.
- [x] M-02: Select a compatible library or reference implementation; record source/version/license and validate against known-answer vectors.
- [x] M-03: Implement Noekeon/OFB encryption and decryption, including arbitrary-length payloads.
- [x] M-04: Implement a unique IV policy for each encryption key and reject malformed input. Coordinate directional key sizes with Oshri.
- [x] M-05: Implement Encrypt-then-MAC using separate HMAC-SHA-256 keys. Authenticate metadata (session, direction, sequence, IV) and ciphertext. Verify tags with constant-time comparison before decrypting.
- [x] M-06: Implement authenticated record serialization and strict sequence/replay checks. Reject wrong session/direction and duplicate or malformed records; do not advance state on invalid records.
- [x] M-07: Implement seal/open using injected session keys, initially from shared test fixtures instead of a live handshake.
- [x] M-08: Add independent tests: published known-answer vectors, round trips, empty/partial/long messages, invalid key, modified ciphertext, IV, header or tag, malformed records, duplicate sequence numbers and unique IVs.
- [x] M-09: Provide example records and a test-only secure channel adapter for Din's independent application tests.
- [x] M-10: Document API, source, cryptographic parameters, why OFB needs separate integrity protection, test instructions and results.

**Independent development:** Use fixed test-only session keys and local records. No dependency on Oshri's handshake or Din's KEM.

**Definition of done:** Authenticated messages round-trip with fixture keys. All modified and replayed records are rejected before plaintext is released; known-answer and contract tests pass.

### Track C — Din: Post-Quantum KEM & PIN Authorization

Example task branch: `feature/d-08-locker-authorization`

- [x] D-01: Study ML-KEM-512 (FIPS 203), encapsulation/decapsulation, key sizes and the shared-secret model.
- [x] D-02: Select a library with actual ML-KEM-512 support (do not silently substitute a different legacy Kyber variant). Record version and parameter sizes.
- [x] D-03: Implement generateKeyPair, encapsulate and decapsulate; define how the locker retains its private key and the phone pins its public key. Supply Oshri with interface fixtures.
- [x] D-04: Test matching shared secrets, fresh encapsulations, incorrect keys and malformed/altered ciphertext. A changed ML-KEM ciphertext may yield a different secret rather than an error; Finished must detect mismatched keys during integration.
- [x] D-05: Study and implement or integrate HOTP as specified by RFC 4226 (counter-based HMAC-SHA-1, separate provisioned seed, PIN string retaining leading zeros). Validate against RFC test vectors. [Notes](docs/algorithms/hotp.md#what-it-does)
- [x] D-06: Implement pickup issuance and persisted state: order identity, customer/locker binding, PIN reference/counter, expiry and unused/consumed state. Use an injectable clock for tests. [API](docs/algorithms/hotp.md#pickup-service-locker-app)
- [x] D-07: Implement time-limited, single-use PIN validation, failed-attempt limits and atomic consumption before opening. Ensure two concurrent requests cannot both succeed. [Order states](docs/algorithms/hotp.md#order-states)
- [x] D-08: Implement simulated locker authorization: authenticated session, valid courier signature, authorized order, correct PIN, not expired and not consumed. Inject a fake signature verifier and channel during development. [Implementation and test results](docs/algorithms/hotp.md#locker-authorization-locker-app)
- [x] D-09: Add independent tests: correct/wrong PIN, expiry, replay in same and new session, wrong customer/locker/order, missing/forged order signature, concurrent redemption and persistence of consumed status after restart. [Test results](docs/algorithms/hotp.md#tests)
- [x] D-10: Document ML-KEM and HOTP theory, API, source, key sizes, counter vs time-based expiry, state transitions, test instructions and results. [ML-KEM](docs/algorithms/ml-kem-512.md), [HOTP and pickup](docs/algorithms/hotp.md)

**Independent development:** Real KEM and HOTP can be tested directly. Use mocks for signature verification and the secure channel when testing pickup policy.

**Definition of done:** KEM tests and published HOTP vectors pass; a valid pickup succeeds exactly once; invalid, expired, forged or replayed requests are rejected.

## 5. Milestone 2 — Integration Readiness Gate

| Owner | Deliverable before integration |
|---|---|
| Oshri | Handshake, signature and HKDF/Finished tests passing with fake KEM |
| Matan | Noekeon/OFB and protected-record tests passing using fixture keys |
| Din | ML-KEM, HOTP and locker authorization tests passing using mock dependencies |
| All | Shared schemas, encoding, key sizes, interfaces and test fixtures agreed |

- [ ] G-08: Every owner runs their unit and contract tests; records commands/results and remaining limitations.
- [ ] G-09: Each owner checks the final diff and confirms agreement from all affected owners for shared contract changes.
- [ ] G-10: Verify that production paths cannot use mock providers or test keys. Review handling of errors, secrets and sensitive logging.
- [ ] G-11: Verify that all three tracks are merged into main and the combined suite passes on the same commit.

## 6. Milestone 3 — Joint Integration (Next Phase)

- [ ] I-01 — Oshri + Din: replace the mock KEM with real ML-KEM-512; validate that both peers derive matching keys, and invalid handshake attempts fail.
- [ ] I-02 — Oshri + Matan: connect handshake session keys to the secure record layer; verify bidirectional messages and modified/replayed record rejection.
- [ ] I-03 — All: connect courier signature verification and the HOTP locker policy to the protected channel.
- [ ] I-04 — All: build the communicating phone and locker programs, plus simulated courier order issuance. Prefer a minimal CLI initially.
- [ ] I-05 — All: run the full success scenario and mandatory negative cases: modified ciphertext, forged/missing signature, handshake replay, message replay, expired PIN, and reuse of a consumed PIN even in a fresh session.
- [ ] I-06 — All: document reproducible setup, execution and test commands; assemble report and rehearse the live demonstration.

Integrate a minimal vertical slice early and periodically rather than postponing all integration until the end.

## 7. AI-Assisted Development Workflow

1. Give each AI agent this roadmap, docs/protocol.md, its owned module, relevant contracts and test fixtures.
2. Assign one task ID per prompt and use its own branch from the latest main.
3. Build against interfaces and mocks; never wait for another module's implementation.
4. Obtain affected owners’ agreement before changing their modules or shared contracts. Flag disagreements instead of guessing.
5. Do not substitute required algorithms, skip validation, hardcode secrets or weaken cryptography to pass tests. Use secure randomness in normal execution; mocks/fixtures are test-only.
6. Ask AI to explain its implementation, identify assumptions, cite standard vectors or library documentation, and implement meaningful negative tests.
7. Run tests, manually review results, commit small changes with task IDs, and mark tasks complete only when verified.
8. Keep documentation up to date so everyone can explain their own code and the entire protocol in the final presentation.

### Reusable prompt

> Read roadmap.md, docs/protocol.md and the current shared interfaces. I am [team member], responsible for [task ID]. Inspect the existing code, propose a short implementation plan, and edit only the files owned by my track. Preserve the specified algorithms and shared contracts. Use mocks or fixtures instead of depending on unfinished modules. Add success and negative tests, run them, document exact commands/results, explain relevant cryptographic concepts, identify limitations and list changed files. Do not guess or silently change shared specifications. Update the task checkbox only after its acceptance criteria are met.

## 8. Report and Presentation

During development, each member documents the theory, algorithm steps, key sizes, implementation source/version, security properties, limitations and test results of their own components.

- [ ] Oshri: handshake diagram, ElGamal, HKDF, Finished, transcript authentication.
- [ ] Matan: Noekeon, OFB, IV management, HMAC integrity, replay protection.
- [ ] Din: ML-KEM-512, HOTP, PIN expiry, atomic consumption and attack rejection.
- [ ] All: review each other's explanations, prepare one combined key-size table and test matrix, rehearse the demonstration and questions.

Document limitations honestly: ElGamal signatures are classical, a static pinned KEM key does not establish forward secrecy, and the protocol is an educational design.

## 9. References

- Course workbook: Crypto_Topics_2027 (5) (1).xlsx — Topics 2027, Project 29; Requirements, items 1–8.
- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- RFC 5869 (HKDF): https://www.rfc-editor.org/info/rfc5869/
- RFC 4226 (HOTP and test vectors): https://www.rfc-editor.org/rfc/rfc4226.html
- NIST block cipher modes (OFB): https://csrc.nist.gov/projects/block-cipher-techniques/bcm/current-modes
- Add exact Noekeon and ElGamal specifications and library references during Milestone 0.
