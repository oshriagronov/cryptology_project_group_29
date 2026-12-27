"""The locker's decision to open. Runs in the locker app (D-08)."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from contracts import ConfirmedSession, Order, Pickup, Role

from .service import Result


class Refusal(Enum):
    """Refused before the PIN was looked at, so no attempt was counted."""

    NO_SESSION = "no confirmed session with this locker"
    BAD_SIGNATURE = "missing or invalid courier signature"


@dataclass(frozen=True)
class Decision:
    """`reason` is for the locker only. Tell the phone just opened or denied."""

    reason: Refusal | Result

    @property
    def opened(self) -> bool:
        return self.reason is Result.ACCEPTED


class LockerAuthorizer:
    def __init__(
        self,
        locker_id: str,
        pickups: Pickup,
        encode_order: Callable[[Order], bytes],
        verify_courier: Callable[[bytes, bytes], bool],
        seed_for: Callable[[str], bytes],
        open_door: Callable[[str], None],
    ):
        """Connect the locker's parts. Every one is required: there are no defaults.

        encode_order: the exact bytes the courier signs (docs/protocol.md).
        verify_courier: checks (message, signature) with the pinned courier key.
        seed_for: the HOTP seed of a customer at this locker.
        open_door: the simulated lock, called with the order ID.
        """
        self._locker_id = locker_id
        self._pickups = pickups
        self._encode_order = encode_order
        self._verify_courier = verify_courier
        self._seed_for = seed_for
        self._open_door = open_door

    def authorize(
        self, session: ConfirmedSession, order_id: str, signature: bytes, pin: str
    ) -> Decision:
        """Open the locker only if every check passes. Treat any exception as denied.

        The PIN comes last because a correct one is used up by the check.
        """
        # A ConfirmedSession cannot be created before Finished is verified.
        if (
            not isinstance(session, ConfirmedSession)
            or session.role is not Role.LOCKER
            or session.locker_id != self._locker_id
        ):
            return Decision(Refusal.NO_SESSION)

        # The customer is the one proven by the handshake, never one named in the request.
        order = self._pickups.get_order(order_id)
        if order is None or (order.customer_id, order.locker_id) != (
            session.customer_id,
            self._locker_id,
        ):
            return Decision(Result.UNKNOWN_ORDER)

        # Verify over the locker's own copy, so a changed order fails.
        if self._verify_courier(self._encode_order(order), signature) is not True:
            return Decision(Refusal.BAD_SIGNATURE)

        result = self._pickups.validate_and_consume(
            order_id, session.customer_id, self._locker_id, pin, self._seed_for(session.customer_id)
        )
        # The order is already saved as consumed, so a crash here cannot allow a second opening.
        if result is Result.ACCEPTED:
            self._open_door(order_id)
        return Decision(result)
