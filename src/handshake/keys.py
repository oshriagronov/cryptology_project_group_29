"""Group 29 v1 key schedule between the locker nonce and Finished."""

import hmac
from dataclasses import dataclass, field

from contracts import ProtocolError, Role, TrafficKeys

from .exchange import PendingExchange


@dataclass(frozen=True)
class PendingKeys:
    """Local directions for the handshake. Only Finished can confirm a session."""

    session_id: bytes
    outbound: TrafficKeys
    inbound: TrafficKeys
    outbound_finished: bytes = field(repr=False)
    inbound_finished: bytes = field(repr=False)


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.digest(salt, ikm, "sha256")


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 section 2.3. Every v1 output fits in the first SHA-256 block."""
    if not 1 <= length <= 32:
        raise ProtocolError("expected a single HKDF block")
    return hmac.digest(prk, info + b"\x01", "sha256")[:length]


def derive_keys(pending: PendingExchange) -> PendingKeys:
    """Derive the session ID and six keys from the accepted H, A, B exchange."""
    transcript = pending.state.transcript_hash
    na, nb = pending.hello.na, pending.nonce.nb
    for value in (pending.secret, na, nb, transcript):
        if not isinstance(value, bytes) or len(value) != 32:
            raise ProtocolError("invalid key derivation input")
    prk = _extract(na + nb, pending.secret)

    def output(label: bytes, size: int) -> bytes:
        return _expand(prk, b"G29/v1/" + label + transcript, size)

    def traffic(direction: bytes) -> TrafficKeys:
        return TrafficKeys(output(direction + b"/enc", 16), output(direction + b"/mac", 32))

    if pending.state.role is Role.CUSTOMER:
        outbound, inbound = b"c2l", b"l2c"
    else:
        outbound, inbound = b"l2c", b"c2l"
    return PendingKeys(
        session_id=output(b"sid", 32),
        outbound=traffic(outbound),
        inbound=traffic(inbound),
        outbound_finished=output(outbound + b"/finished", 32),
        inbound_finished=output(inbound + b"/finished", 32),
    )
