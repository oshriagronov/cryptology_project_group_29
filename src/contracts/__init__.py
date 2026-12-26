"""Shared interfaces for protocol v1. Concrete implementations are injected by the app."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from .wire import Kind, ProtocolError, Transport, encode_id, frame, receive


class Role(Enum):
    CUSTOMER = "customer"
    LOCKER = "locker"


@dataclass(frozen=True)
class TrafficKeys:
    encryption: bytes = field(repr=False)
    mac: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.encryption, bytes) or len(self.encryption) != 16:
            raise ProtocolError("invalid encryption key length")
        if not isinstance(self.mac, bytes) or len(self.mac) != 32:
            raise ProtocolError("invalid MAC key length")


@dataclass(frozen=True)
class ConfirmedSession:
    """Only the completed handshake may publish this context to the application."""

    customer_id: str
    locker_id: str
    role: Role
    session_id: bytes
    outbound: TrafficKeys
    inbound: TrafficKeys
    confirmed: bool

    def __post_init__(self):
        if self.confirmed is not True:
            raise ProtocolError("handshake incomplete")
        if not isinstance(self.session_id, bytes) or len(self.session_id) != 32:
            raise ProtocolError("invalid session ID")
        encode_id(self.customer_id)
        encode_id(self.locker_id)
        if not isinstance(self.role, Role):
            raise ProtocolError("invalid peer context")
        if not isinstance(self.outbound, TrafficKeys) or not isinstance(self.inbound, TrafficKeys):
            raise ProtocolError("missing traffic keys")
        if self.outbound.encryption == self.inbound.encryption or self.outbound.mac == self.inbound.mac:
            raise ProtocolError("directions require distinct keys")


class Kem(Protocol):
    def generate_key_pair(self) -> tuple[bytes, bytes]: ...
    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]: ...
    def decapsulate(self, private_key: bytes, ciphertext: bytes) -> bytes: ...


class Signatures(Protocol):
    def generate_key_pair(self) -> tuple[bytes, bytes]: ...
    def sign(self, private_key: bytes, message: bytes) -> bytes: ...
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


class TrustStore(Protocol):
    def customer_public(self, customer_id: str) -> bytes: ...
    def locker_public(self, locker_id: str) -> bytes: ...
    def courier_public(self) -> bytes: ...


class Handshake(Protocol):
    def establish_session(
        self, role: Role, transport: Transport, customer_id: str | None, locker_id: str,
        private_key: bytes, trusted: TrustStore, kem: Kem, signatures: Signatures,
    ) -> ConfirmedSession: ...


class Channel(Protocol):
    """One instance per confirmed session owns both sequence counters."""

    def seal(self, plaintext: bytes) -> bytes: ...
    def open(self, record: bytes) -> bytes: ...


class Hotp(Protocol):
    def generate(self, seed: bytes, counter: int) -> str: ...
    def verify(self, seed: bytes, counter: int, pin: str) -> bool: ...


class Order(Protocol):
    """Read-only projection of the signed fields of Din's PickupOrder."""

    @property
    def order_id(self) -> str: ...
    @property
    def customer_id(self) -> str: ...
    @property
    def locker_id(self) -> str: ...
    @property
    def parcel_id(self) -> str: ...
    @property
    def counter(self) -> int: ...
    @property
    def issued_at(self) -> int: ...
    @property
    def expires_at(self) -> int: ...


class Pickup(Protocol):
    def issue_pickup(
        self, order_id: str, customer_id: str, locker_id: str, parcel_id: str,
        seed: bytes, validity_seconds: int = 86400,
    ) -> tuple[Order, str]: ...
    def get_order(self, order_id: str) -> Order | None: ...
    def validate_and_consume(
        self, order_id: str, customer_id: str, locker_id: str, pin: str, seed: bytes,
    ) -> Enum: ...


class Decision(Protocol):
    @property
    def opened(self) -> bool: ...


class Authorizer(Protocol):
    def authorize(
        self, session: ConfirmedSession, order_id: str, signature: bytes, pin: str
    ) -> Decision: ...
