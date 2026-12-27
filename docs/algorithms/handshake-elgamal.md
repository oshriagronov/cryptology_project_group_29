# O-01 · How the phone and locker authenticate each other

The phone needs to know which locker will receive the PIN. The locker needs
to know which customer is connected. Even when both checks pass, the locker
still needs the courier's approval for this particular pickup.

The [v1 protocol](../protocol.md) defines the bytes. This walkthrough follows
one connection through [the Python interfaces](../../src/contracts/__init__.py).
Here `||` means byte concatenation. Each frame includes its six-byte header.

## Follow a pickup from customer C1 at locker L1

Before the connection, C1's phone has L1's pinned ML-KEM-512 public key.
L1 has its matching private key, C1's ElGamal public key and a separate
courier public key. The IDs select keys installed offline.

| Frame | Direction | What happens |
| --- | --- | --- |
| H · Hello | Phone → locker | Send C1, L1 and a fresh 32-byte random value Na. The locker checks its ID and looks up C1. At this point C1 is a claimed identity. |
| A · Customer authentication | Phone → locker | The phone encapsulates to L1's key, getting ciphertext C (768 bytes) and secret Z (32 bytes). It sends C and a 512-byte ElGamal signature over `"G29/customer/v1" || H || C`. L1 verifies C1's signature before decapsulating C to recover Z. |
| B · Locker nonce | Locker → phone | After verifying the signature, L1 must atomically reserve (C1, Na) before sending its fresh 32-byte Nb. A duplicate fails even after restart. Both sides can now derive keys. |
| F · Customer Finished | Phone → locker | L1 verifies the phone's 32-byte tag. This confirms that the sender derived the customer Finished key for this transcript. |
| L · Locker Finished | Locker → phone | L1 sends its own 32-byte tag covering the transcript hash and F. The phone verifies it to authenticate the locker using the pinned key. |

**Why does the signature stop at C?** The phone signs before Nb exists.
The signature binds the IDs, Na and C. A recorded H and A still carry a
valid signature, so L1 remembers each accepted (customer ID, Na) for the
lifetime of the customer key. Finished then binds both parties to B as well.

**Which bytes count?** For C1 and L1, H is 6 + 3 + 3 + 32 = 44 bytes.
Each two-byte ID has a one-byte length prefix. The phone signs the domain
prefix, those 44 bytes and raw C. Only after signing can it construct A.
When using [receive](../../src/contracts/wire.py), restore the header with
`frame(kind, payload)` before hashing a complete frame.

## From one secret to two directions

Both peers compute these values locally using SHA-256 and [HKDF](https://www.rfc-editor.org/rfc/rfc5869#section-2).

```text
T   = SHA256(H || A || B)
PRK = HKDF-Extract(salt=Na || Nb, IKM=Z)
output(label, size) = HKDF-Expand(PRK, "G29/v1/" || label || T, size)
```

The labels give each output a distinct purpose. Derive one 32-byte session
ID (`sid`) and three keys per direction. For example, `c2l/enc` gives the
phone's outgoing 16-byte Noekeon key and the locker's incoming key.
Each direction also has a 32-byte record MAC key and a 32-byte Finished key.
Use `l2c` for the return path.

```text
F payload = HMAC-SHA-256(c2l/finished key, "customer" || T)
L payload = HMAC-SHA-256(l2c/finished key, "locker" || T || F)
```

F in the second line includes its header. Compare [HMAC](https://www.rfc-editor.org/rfc/rfc2104) tags in constant time.
The locker releases a ConfirmedSession after checking F and successfully
sending L. The phone releases one after checking L. If the peers derive
different secrets, the Finished check fails. Abort on any failed check,
close the connection and discard pending secrets. Retry with fresh nonces
and encapsulation.

## How ElGamal signs a message

The customer and courier each have their own private exponent x and public
value y = g^x mod p. The [classic scheme, algorithms 11.63–11.64](https://cacr.uwaterloo.ca/hac/about/chap11.pdf#page=31)
uses the following steps for a message M.

1. Interpret SHA-256(M) as an unsigned integer h. Choose a fresh secret k
   coprime to p−1 so that its inverse exists modulo p−1.
2. Compute r = g^k mod p and s = (h − x·r)·k⁻¹ mod (p−1). Retry with a
   fresh k if s is zero.
3. The verifier checks the encoding and ranges 1 ≤ r < p and 1 ≤ s < p−1,
   then accepts exactly when g^h ≡ y^r · r^s (mod p). Missing or malformed
   signatures return false.

Why it works: substituting y and r gives g^(x·r + k·s). The signing equation
makes that exponent equal to h modulo p−1, so both sides agree modulo p.

### Work it out with small numbers

For arithmetic practice take p = 23, g = 5, x = 6 and pretend h = 13.
The public value is 5^6 mod 23 = 8. Choose k = 7. Its inverse modulo 22
is 19 because 7 × 19 = 6 × 22 + 1.

```text
r = 5^7 mod 23 = 17
s = (13 − 6 × 17) × 19 mod 22 = 3
Verify: 5^13 mod 23 = 21 = (8^17 × 17^3) mod 23
```

The signer keeps x and k secret. The verifier needs only the public parameters,
y, the message and the signature (17, 3). These tiny numbers illustrate the
equation only.

### Project parameters

V1 takes the 2048-bit prime p from [RFC 3526 §3](https://www.rfc-editor.org/rfc/rfc3526#section-3)
and sets g = p−2. With q = (p−1)/2, check g² mod p ≠ 1 and g^q mod p = p−1.
Sample x from 1 through p−2 excluding q. Sample each independent k from
1 through p−2 with the coprimality check above. Use cryptographically secure
randomness for both. The signing secret k stays local. Na and Nb travel
openly in the handshake.

Encode x and y in 256 bytes each. A signature is two fixed-width 256-byte
unsigned big-endian integers, r followed by s. The project uses ML-KEM-512
for all key establishment. The static locker key provides no forward secrecy,
and classical ElGamal limits the post-quantum guarantees of the overall design.

## What authorizes a pickup?

After L passes verification, the phone sends the order ID, courier signature
and six-digit PIN inside a protected record. The locker reconstructs the
[signed order](../protocol.md#pickup-and-persistence) from storage using the
`G29/order/v1` prefix. The distinct prefix and courier key separate approval
of an order from authentication of the customer. The locker checks the
customer and locker binding, courier signature, validity window and PIN policy.
It must consume the authorization atomically before simulating an open.

For the presentation, consider a valid session for C1 carrying an order for
C2. The handshake succeeded for C1. The locker denies the pickup because the
order belongs to C2, even if the courier signature is valid.

## O-01 verification

Manual review against protocol v1 and the Python contracts covered the
signature inputs, frame boundaries and session release conditions. A Python
integer check reproduced (17, 3) and 21 on both sides of the example.
`OQS_INSTALL_PATH="$PWD/.venv/native" .venv/bin/python -m pytest -q` passed
186 tests. The suite uses signature and session fixtures at this stage.
Real ElGamal and end-to-end handshake checks belong to later Track A tasks.
