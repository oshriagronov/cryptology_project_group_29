"""Pickup PINs, orders and the locker's decision to open. Runs in the locker app.

Issue an order:   PickupService(path).issue_pickup(...) -> (PickupOrder, pin)
Open the locker:  LockerAuthorizer(...).authorize(session, order_id, signature, pin) -> Decision

LockerAuthorizer is the only entry point for opening. Interfaces, errors and an
example: docs/algorithms/hotp.md.
"""

from .authorization import Decision, LockerAuthorizer, Refusal
from .hotp import HotpError, generate_seed
from .service import PickupService, Result
from .store import PickupError, PickupOrder, State

__all__ = [
    "Decision",
    "HotpError",
    "LockerAuthorizer",
    "PickupError",
    "PickupOrder",
    "PickupService",
    "Refusal",
    "Result",
    "State",
    "generate_seed",
]
