"""Event shapes: the only code that maps tag letters to names.

One pure module per area holds that area's kinds, parsers, unsigned templates
and validators. No module here imports the program that uses it, opens a
connection or reads a setting.

The registry below lists every kind a client accepts for publishing, each
with its validator, which the client runs on each event of that kind before
it sends the event to a relay. An area module registers each kind it owns.
A validator takes an event that already passed the NIP-01 checks and returns
None when the event is acceptable, else the reason.

The Fuzz core holds this package and the modules patron_proof, proofs,
tags, deletion and relays; a client that uses it adds its own area modules
for the kinds it adds. A publication is read by loudpi.fuzz.model. So nothing
here imports an area module by name or at run time: the client imports its
own, and each registers its kinds as it loads.
"""

from collections.abc import Callable
from dataclasses import dataclass

from ..model.values import RefusedError
from .nip01 import JsonObject

Validator = Callable[[JsonObject], str | None]


@dataclass(frozen=True)
class Kind:
    number: int
    name: str
    # The module that registered the kind, which owns its tags.
    owner: str
    validate: Validator


REGISTRY: dict[int, Kind] = {}


def register(number: int, name: str, validate: Validator) -> Kind:
    """Add a kind to the registry. A kind has one owner, so a second call raises."""
    if not 0 <= number <= 65535:
        raise RefusedError(f"kind {number} is outside 0 to 65535")
    if number in REGISTRY:
        raise RefusedError(f"kind {number} is already registered by {REGISTRY[number].owner}")
    kind = Kind(number, name, validate.__module__, validate)
    REGISTRY[number] = kind
    return kind


def registered(number: int) -> Kind | None:
    return REGISTRY.get(number)


def replaceable(number: int) -> bool:
    """NIP-01 replaceable kinds: 0, 3 and 10000 to 19999."""
    return number in (0, 3) or 10000 <= number < 20000


def addressable(number: int) -> bool:
    """NIP-01 addressable kinds: 30000 to 39999, one version per key, kind and d."""
    return 30000 <= number < 40000


def ephemeral(number: int) -> bool:
    return 20000 <= number < 30000
