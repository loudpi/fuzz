"""Event shapes: the only code that maps tag letters to names.

One pure module per area holds that area's kinds, parsers, unsigned templates
and validators. No module here imports the program that uses it, opens a
connection or reads a setting.

Each validator takes an event that already passed the NIP-01 checks and
returns None when the event is acceptable, else the reason: check_deletion in
deletion, check in patron_proof, check_relay_list and check_inbox in
loudpi.fuzz.relay_lists. A program that publishes runs the one for the kind
it sends.
"""


def replaceable(number: int) -> bool:
    """NIP-01 replaceable kinds: 0, 3 and 10000 to 19999."""
    return number in (0, 3) or 10000 <= number < 20000


def addressable(number: int) -> bool:
    """NIP-01 addressable kinds: 30000 to 39999, one version per key, kind and d."""
    return 30000 <= number < 40000


def ephemeral(number: int) -> bool:
    return 20000 <= number < 30000
