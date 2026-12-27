"""Mutual key confirmation for protocol v1."""

import hmac
from contextlib import suppress

from contracts import (
    ConfirmedSession, Kem, ProtocolError, Role, Signatures, Transport, TrustStore,
)

from .exchange import PendingExchange, exchange
from .keys import PendingKeys, derive_keys
from .messages import CustomerFinished, LockerFinished
from .state import HandshakeState


def _finish(state: HandshakeState, keys: PendingKeys) -> None:
    transcript = state.transcript_hash
    if state.role is Role.CUSTOMER:
        tag = hmac.digest(keys.outbound_finished, b"customer" + transcript, "sha256")
        state.send(CustomerFinished(tag))
        reply = state.receive()
        expected = hmac.digest(
            keys.inbound_finished, b"locker" + transcript + state.customer_finished_frame, "sha256"
        )
        if not isinstance(reply, LockerFinished) or not hmac.compare_digest(expected, reply.tag):
            raise ProtocolError("invalid locker Finished")
        state.accept()
    else:
        request = state.receive()
        expected = hmac.digest(keys.inbound_finished, b"customer" + transcript, "sha256")
        if not isinstance(request, CustomerFinished) or not hmac.compare_digest(expected, request.tag):
            raise ProtocolError("invalid customer Finished")
        state.accept()
        tag = hmac.digest(
            keys.outbound_finished, b"locker" + transcript + state.customer_finished_frame, "sha256"
        )
        state.send(LockerFinished(tag))


def _confirm(pending: PendingExchange) -> ConfirmedSession:
    state, hello = pending.state, pending.hello
    try:
        keys = derive_keys(pending)
        del pending
        _finish(state, keys)
        return ConfirmedSession(
            hello.customer_id, hello.locker_id, state.role, keys.session_id,
            keys.outbound, keys.inbound, confirmed=True,
        )
    except Exception:
        state.abort()
        raise


def establish_session(
    role: Role, transport: Transport, customer_id: str | None, locker_id: str,
    private_key: bytes, trusted: TrustStore, kem: Kem, signatures: Signatures,
) -> ConfirmedSession:
    """Release traffic keys only after the local Finished obligations succeed."""
    try:
        return _confirm(exchange(
            role, transport, customer_id, locker_id, private_key, trusted, kem, signatures
        ))
    except Exception:
        # The shared Transport protocol also permits adapters without close().
        close = getattr(transport, "close", None)
        if close is not None:
            with suppress(Exception):
                close()
    # Raise outside the handler so provider tracebacks cannot retain pending keys.
    raise ProtocolError("handshake failed")
