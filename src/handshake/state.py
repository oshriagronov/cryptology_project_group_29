"""Connection-local message sequencing. The caller owns peer authentication."""

from hashlib import sha256

from contracts import Kind, ProtocolError, Role, Transport, frame, receive

from .messages import CIPHERTEXT_BYTES, Message, decode, encode

# Each row names the only legal sender and message at that point.
_STEPS = (
    (Role.CUSTOMER, Kind.HELLO),
    (Role.CUSTOMER, Kind.CUSTOMER_AUTH),
    (Role.LOCKER, Kind.LOCKER_NONCE),
    (Role.CUSTOMER, Kind.CUSTOMER_FINISHED),
    (Role.LOCKER, Kind.LOCKER_FINISHED),
)


class HandshakeState:
    """One instance per connection. Completing the frame sequence grants no keys."""

    def __init__(self, role: Role, transport: Transport):
        if not isinstance(role, Role):
            raise ProtocolError("invalid handshake role")
        self._role = role
        self._transport = transport
        self._frames: dict[Kind, bytes] = {}
        self._pending: bytes | None = None
        self._failed = False

    @property
    def role(self) -> Role:
        return self._role

    @property
    def complete(self) -> bool:
        """True only for the completed message sequence."""
        return len(self._frames) == len(_STEPS)

    def abort(self) -> None:
        """Permanently abandon this exchange. The connection owner closes the stream."""
        self._failed = True
        self._pending = None
        self._frames.clear()

    def _expected(self, *, sending: bool) -> Kind:
        if self._failed or self.complete or self._pending is not None:
            self.abort()
            raise ProtocolError("handshake cannot advance")
        sender, kind = _STEPS[len(self._frames)]
        if (sender == self._role) != sending:
            self.abort()
            raise ProtocolError("wrong handshake direction")
        return kind

    def send(self, message: Message) -> None:
        """Record an outgoing frame only after sendall succeeds."""
        kind = self._expected(sending=True)
        try:
            data = encode(message)
            if message.kind != kind:
                raise ProtocolError("unexpected outgoing handshake message")
            self._transport.sendall(data)
        except (ProtocolError, OSError) as error:
            self.abort()
            raise ProtocolError("handshake send failed") from error
        self._frames[kind] = data

    def receive(self) -> Message:
        """Hold the incoming frame until the caller finishes its checks."""
        kind = self._expected(sending=False)
        try:
            payload = receive(self._transport, kind)
            message = decode(kind, payload)
        except (ProtocolError, OSError) as error:
            self.abort()
            raise ProtocolError("handshake receive failed") from error
        self._pending = frame(kind, payload)
        return message

    def accept(self) -> None:
        """Advance after validating the pending message. Call abort on failure."""
        if self._pending is None:
            self.abort()
            raise ProtocolError("no pending handshake message")
        _, kind = _STEPS[len(self._frames)]
        self._frames[kind] = self._pending
        self._pending = None

    def _required(self, kind: Kind) -> bytes:
        if kind not in self._frames:
            self.abort()
            raise ProtocolError("handshake frame unavailable")
        return self._frames[kind]

    def customer_signed_bytes(self, ciphertext: bytes) -> bytes:
        """The signature covers framed H and the raw KEM ciphertext."""
        if not isinstance(ciphertext, bytes) or len(ciphertext) != CIPHERTEXT_BYTES:
            self.abort()
            raise ProtocolError("invalid ciphertext length")
        return b"G29/customer/v1" + self._required(Kind.HELLO) + ciphertext

    @property
    def transcript_hash(self) -> bytes:
        """T stops at B, including all three wire headers."""
        hello = self._required(Kind.HELLO)
        auth = self._required(Kind.CUSTOMER_AUTH)
        nonce = self._required(Kind.LOCKER_NONCE)
        return sha256(hello + auth + nonce).digest()

    @property
    def customer_finished_frame(self) -> bytes:
        """The locker Finished calculation also authenticates the entire F frame."""
        return self._required(Kind.CUSTOMER_FINISHED)
