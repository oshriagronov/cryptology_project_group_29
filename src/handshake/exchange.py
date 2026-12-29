"""Customer authentication and KEM exchange through B, before key confirmation."""

from dataclasses import dataclass, field

from contracts import Kem, ProtocolError, Role, Signatures, Transport, TrustStore

from .messages import CustomerAuth, Hello, LockerNonce
from .replay import reserve_nonce
from .state import HandshakeState


@dataclass(frozen=True)
class PendingExchange:
    """Connection-local inputs to key derivation. Neither peer may send records yet."""

    state: HandshakeState
    hello: Hello
    nonce: LockerNonce
    secret: bytes = field(repr=False)


def _check_secret(secret: bytes) -> None:
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise ProtocolError("invalid KEM shared secret")


def exchange(
    role: Role, transport: Transport, customer_id: str | None, locker_id: str,
    private_key: bytes, trusted: TrustStore, kem: Kem, signatures: Signatures,
) -> PendingExchange:
    """Run H, A and B on a fresh stream. The connection owner closes it on failure."""
    state = HandshakeState(role, transport)
    try:
        if role is Role.CUSTOMER:
            if customer_id is None:
                raise ProtocolError("missing customer ID")
            hello = Hello(customer_id, locker_id)
            public_key = trusted.locker_public(locker_id)
            state.send(hello)
            ciphertext, secret = kem.encapsulate(public_key)
            _check_secret(secret)
            signature = signatures.sign(private_key, state.customer_signed_bytes(ciphertext))
            state.send(CustomerAuth(ciphertext, signature))
            nonce = state.receive()
            if not isinstance(nonce, LockerNonce):
                raise ProtocolError("expected locker nonce")
            state.accept()
        else:
            if customer_id is not None:
                raise ProtocolError("locker must resolve customer from Hello")
            hello = state.receive()
            if not isinstance(hello, Hello) or hello.locker_id != locker_id:
                raise ProtocolError("unexpected locker ID")
            public_key = trusted.customer_public(hello.customer_id)
            state.accept()
            auth = state.receive()
            if not isinstance(auth, CustomerAuth):
                raise ProtocolError("expected customer authentication")
            signed = state.customer_signed_bytes(auth.ciphertext)
            if not signatures.verify(public_key, signed, auth.signature):
                raise ProtocolError("customer signature rejected")
            reserve_nonce(hello.customer_id, hello.na)
            secret = kem.decapsulate(private_key, auth.ciphertext)
            _check_secret(secret)
            state.accept()
            nonce = LockerNonce()
            state.send(nonce)
        return PendingExchange(state, hello, nonce, secret)
    except ProtocolError:
        state.abort()
        raise
    except Exception as error:
        # Injected providers have distinct exception types outside the wire contract.
        state.abort()
        raise ProtocolError("handshake exchange failed") from error
