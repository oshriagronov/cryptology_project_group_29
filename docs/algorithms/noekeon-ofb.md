# M-01 to M-10 · Noekeon/OFB secure records

Matan owns the application-data channel in `src/secure_channel/`. The implementation
uses direct-key Noekeon with a 128-bit block and 128-bit key in full-block OFB
mode. The record layer uses a separate HMAC-SHA-256 key and never releases plaintext
before tag verification.

## Choice and parameters

| Item | Value |
|---|---|
| Cipher | Noekeon, direct-key mode |
| Block | 128 bits / 16 bytes |
| Key | 128 bits / 16 bytes |
| Mode | OFB with full 128-bit feedback |
| IV | 16 bytes: eight zero bytes followed by the u64 sequence |
| Integrity | HMAC-SHA-256, 32-byte tag |
| Implementation | Python 3 implementation following the direct-key specification |
| Reference | [Noekeon specification](https://gro.noekeon.org/Noekeon-spec.pdf) and [Bouncy Castle Java reference](https://github.com/bcgit/bc-java/blob/master/core/src/main/java/org/bouncycastle/crypto/engines/NoekeonEngine.java) |

The implementation uses the standard-library `hmac` and `hashlib` modules. It adds
no package dependency. Python integer operations are not claimed to provide
constant-time confidentiality properties.

## API

Import with `import secure_channel` or import the module package through `src/`.
Core calls:

| Call | Result |
|---|---|
| `encrypt_block(key, block)` | One 16-byte Noekeon ciphertext block |
| `decrypt_block(key, block)` | One 16-byte Noekeon plaintext block |
| `ofb_crypt(key, iv, data)` | Encrypt or decrypt arbitrary-length bytes in OFB |
| `encrypt(key, iv, plaintext)` | OFB ciphertext |
| `decrypt(key, iv, ciphertext)` | OFB plaintext |
| `Channel(session).seal(plaintext)` | Complete kind-6 authenticated frame |
| `Channel(session).open(record)` | Verified plaintext, or `ProtocolError` |

`seal` uses the session's outbound directional encryption and MAC keys. `open`
uses the inbound keys and the role-specific direction. Each `Channel` owns separate
send and receive u64 counters, starting at zero. Malformed frames, wrong sessions,
wrong directions, wrong sequence numbers or invalid tags close the channel and do
not advance receive state.

## Record format

The complete kind-6 frame is:

```text
u8(1) || u8(6) || u32(payload length) ||
sid[32] || direction[1] || sequence[8] || IV[16] ||
ciphertext[n] || tag[32]
```

The HMAC-SHA-256 input is the six-byte canonical frame header followed by
`sid || direction || sequence || IV || ciphertext`. Tags are compared with
`hmac.compare_digest`. The tag is verified before OFB decrypts or returns bytes.
OFB supplies confidentiality but no authenticity, so the MAC is mandatory.

## Example record use

```python
import secure_channel

channel = secure_channel.Channel(confirmed_session)
record = channel.seal(b"pickup request")
plaintext = receiver_channel.open(record)
```

For independent development, tests use the `sessions` and `fake_channel` fixtures
from `tests/contracts/conftest.py`. The fixtures are test-only and importable only
from tests. Production setup must provide a real `ConfirmedSession`.

## Verification

Run from the repository root:

```sh
python -m pytest -q tests/unit/test_secure_channel.py tests/contracts/test_secure_channel.py
python -m pytest -q
```

Tests cover the direct-key zero-block Noekeon vector
`b1656851699e29fa24b70148503d2dfc`, block decryption, empty and partial OFB payloads,
long payloads, maximum payload size, fixture bidirectional round trips, unique IVs,
malformed keys and blocks, modified ciphertext, IV, header or tag, wrong session
and direction, duplicate sequence numbers and fail-closed channel state.

## Limitations

- OFB is not authenticated by itself; this implementation relies on Encrypt-then-MAC.
- The Python implementation has no constant-time guarantees for Noekeon.
- Counters are monotonic and never reset inside a live channel.
- The direct key is expected to come from a confirmed handshake; this module does
  not derive or provision session keys.
