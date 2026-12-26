# Group 29 protocol v1

This is the shared contract for the two Python CLI processes. The customer connects
to the locker over one TCP stream per pickup. Use loopback for the demo. The
courier is an offline issuer. Only shared types and framing ship in Milestone 0.
The [roadmap](../roadmap.md) tracks each implementation and its acceptance tests.

**Lecturer confirmation (G-07).** Oshri reports that the lecturer accepted a
customer signature and locker authentication by a pinned ML-KEM key plus the
locker Finished. The phone must verify that tag before treating the locker as
authenticated. A separate locker signature is unnecessary for this assignment.
The static locker key provides no forward secrecy. ElGamal is classical.

## Module boundaries

Use [the Python protocols](../src/contracts/__init__.py) as structural types.
Import modules implementing functions directly. No inheritance or global provider
registration is required. Inject the implementations at the application boundary.

| Owner | Input and return convention |
| --- | --- |
| Din | Pass `import kem` as `Kem`. Key pairs are public first. Encapsulation returns ciphertext then secret. Map `KemError` to connection failure. A well-sized altered ciphertext can yield a different secret. Finished detects disagreement. |
| Oshri | `Signatures` signs bytes and verifies against a locally selected public key. Malformed or missing signatures return False. `TrustStore` rejects unknown IDs. |
| Oshri | `Handshake.establish_session` takes the customer's signing private key on the phone or locker KEM private key on the server. The server passes `customer_id=None` at entry and resolves the customer from H against its trust store. It checks the requested locker ID against its own configured ID. Return a `ConfirmedSession` only after successful Finished processing. |
| Matan | Construct one `Channel` per confirmed session. `seal` returns a complete framed record. `open` takes that frame and releases verified bytes. When reading TCP, use `receive(stream, Kind.RECORD)` and restore the canonical header with `frame` before calling `open`. |
| Din | `Hotp` takes a seed and counter. `Pickup` issues, retrieves and atomically redeems orders. `Authorizer` is the sole application entry point for opening. It checks the confirmed locker session, stored order and courier signature before calling `validate_and_consume`. Only `Result.ACCEPTED` permits one simulated open. |

`tests/contracts/conftest.py` supplies independent test doubles. Use `fake_kem`,
`fake_signatures`, `fake_transport` (fragmenting loopback), `sessions` (customer,
locker), `signed_order` (order, bytes, signature, verifier), and `fake_channel`
(one-shot in-memory delivery). Keep all imports of test helpers inside tests.
Runtime setup must fail if any real provider, key or trust entry is missing.

## Encoding and framing

All lengths count bytes. Use unsigned big-endian integers u8, u32, u64. Concatenation
is written as ||. Literal strings are exact ASCII without a terminator. ID(x)
uses `encode_id` and is u8(length) || UTF-8(x), 1–255 bytes, strict UTF-8, case sensitive, no
normalization. Provision IDs in this format. Reject trailing data, invalid sizes,
unknown types, unsupported versions and unexpected states.

Each [frame](../src/contracts/wire.py) is u8(1) || u8(kind) || u32(payload length)
|| payload, at most 65,536 payload bytes. Read exactly six header bytes before
allocating a payload. Set a connection timeout. Frame syntax alone conveys no
authentication. Any framing, timeout, I/O, trust, state or verification error
terminates the session. Map peer failures to ProtocolError at the module boundary,
close the stream, discard pending secrets and return no plaintext. Keep secrets,
PINs and exception details off the wire and out of logs.

## Trust and key provisioning

Use an offline setup step to install the locker's raw ML-KEM-512 public key
(800 bytes) on the phone and the matching private key (1,632 bytes) on the locker.
Provision distinct ElGamal customer and courier key pairs. The locker maps
customer IDs to verification keys and pins one courier verification key. Keep
private keys with their owners in access-restricted local storage under
`.secrets/`. Only a trusted offline update may replace a key. IDs select pinned
entries. Messages carry no verification keys.

Use [classic ElGamal](https://cacr.uwaterloo.ca/hac/about/chap11.pdf#page=32) signatures with SHA-256 interpreted as an unsigned integer.
Use the 2048-bit safe prime p from [RFC 3526 §3](https://www.rfc-editor.org/rfc/rfc3526#section-3)
as a public constant only. Set q = (p−1)/2 and g = p−2. Check g² mod p ≠ 1 and
g^q mod p = p−1 for full order. No DH exchange occurs. Encode private x and
public y as 256 bytes each, signatures as r[256] || s[256]. Sample x from
1..p−2 excluding q, and a fresh independent signing k in 1..p−2 coprime to p−1
with Python secrets. Retry on zero s. Require 1 ≤ r < p and 1 ≤ s < p−1.
Use separate customer and courier signing domains below. This is educational
integer arithmetic without a constant-time guarantee.

## Handshake

Use exact wire frames, including headers, in the listed order. Draw fresh
32-byte Na and Nb with a cryptographic RNG. Brackets denote fixed byte counts.

| Kind | Sender | Payload |
| --- | --- | --- |
| 1 H | Customer | ID(customer_id) || ID(locker_id) || Na[32] |
| 2 A | Customer | C[768] || customer signature[512] |
| 3 B | Locker | Nb[32] |
| 4 F | Customer | customer Finished[32] |
| 5 L | Locker | locker Finished[32] |

The phone encapsulates to the pinned key, yielding C and a 32-byte secret Z.
Sign `"G29/customer/v1" || H || C`. The locker verifies against the provisioned
customer key before decapsulation. Atomically reserve (customer_id, Na) in
persistent storage after signature verification, before sending B. Reject a
duplicate even after restart. Keep reservations for the customer key's lifetime.
Retry failed connections with fresh nonces and encapsulation. A pending handshake
is connection-local and accepts each message once.

Let T = SHA256(H || A || B). Use [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
HKDF-SHA-256 Extract with salt Na || Nb and input Z. For each row run Expand
independently with info `"G29/v1/" || label || T`. For directional rows replace
d with ASCII `c2l` (customer to locker) or `l2c` (locker to customer).

| Label | Output bytes | Use |
| --- | ---: | --- |
| sid | 32 | Public session ID |
| d/enc | 16 | Noekeon key |
| d/mac | 32 | Record HMAC key |
| d/finished | 32 | Handshake only |

F carries HMAC-SHA-256(c2l/finished key, "customer" || T).
The locker checks F before sending L. L carries HMAC-SHA-256(l2c/finished key,
"locker" || T || F). Compare all tags in constant time. The locker publishes
its session after verifying F and successfully sending L. The customer publishes
after verifying L. Discard Finished keys and Z. Map c2l to customer outbound
and locker inbound, and l2c to the reverse. Never resume a session after restart.

## Protected records

Kind 6 has payload sid[32] || direction[1] || sequence[8] || IV[16] ||
ciphertext[n] || tag[32]. Direction 0 is c2l and 1 is l2c. The outer length
is 89 + n, so 0 ≤ n ≤ 65,447. Use a separate u64 counter per direction
starting at zero. Serialize sends and receives within each direction.
Encode IV as eight zero bytes followed by the sequence as u64. A fresh
directional key per session and strict counters ensure unique IVs under that key.
The channel owns both counters for the whole session. Never reset a live key's
counter. Close before wraparound and discard the session after write failure.

Use direct-key Noekeon with a 128-bit block, full-block OFB feedback, no
padding and truncation of the final keystream block to the remaining length.
Compute HMAC-SHA-256 with the directional MAC key over the six-byte header
and the entire payload preceding the tag. Require the expected session, direction,
exact next sequence and IV. Verify the full tag in constant time before decryption.
Advance receive state only on success. Reject invalid records without changing
the counters. Close on failure. OFB alone supplies no integrity.

## Pickup and persistence

The courier signs exactly these bytes in order, matching the immutable fields
of Din's PickupOrder. The order_id is globally unique.

```text
"G29/order/v1" || ID(order_id) || ID(customer_id) || ID(locker_id) ||
ID(parcel_id) || u64(counter) || u64(issued_at) || u64(expires_at)
```

Provision the order in the locker's SQLite database and deliver its ID and
courier signature to the customer offline. The phone sends the signed order
by reference. The locker reconstructs the bytes from its own stored order.
A changed local order fails verification. Keep state, attempt counts, seeds
and PINs outside the signed fields.

Provision a separate random 20-byte HOTP seed per customer and locker to the
issuer and locker offline. Assign a persistent increasing counter per pair
at issuance. Deliver the six ASCII digits to the customer separately in the
simulator. Preserve leading zeros. Use [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226)
HMAC-SHA-1 with the exact stored counter. Never send the seed.

- Request plaintext is 0x01 || ID(order_id) || courier signature[512] || PIN[6].
- Response plaintext is 0x02 || result[1], 0x01 for opened and 0x00 for denied.
  Send both through the channel. Close after the response.
- Require a confirmed locker session, matching customer and locker and valid
  courier signature before counting any PIN attempt. Use Unix seconds and
  issued_at ≤ now < expires_at, default 86,400 seconds. Reject future orders.
- In one SQLite write transaction recheck binding, expiry, unused state and
  attempt limit. Increment failures atomically, locking on the fifth incorrect
  PIN. Commit consumption before simulating an open. Storage errors deny
  access. A failed open leaves the order consumed. Retain usage and lockout
  across restarts and new sessions. Only a fresh order gets a fresh counter.
