"""Deletions and expirations: NIP-09 kind 5 and the NIP-40 expiration tag.

A kind 5 hides events of its own publisher only: each e tag names an event id,
each a tag a coordinate kind:pubkey:d whose pubkey must be the publisher's. A
coordinate hides every version up to the deletion's created_at, so a later
republish shows again. A kind 5 naming another key's event hides nothing.

An e tag hides no publication, K_AUTH, and no set, kind 30003: the Fuzz text
says a deletion request that names a publication only by event id changes no
answer (Fuzz Publishing, Withdrawal), and that one naming a set only by event id is ignored
(Definitions And Test Vectors, Deletion request). A coordinate still hides
both. An event of any kind the Fuzz text gives no such rule keeps NIP-09's
reading of an e tag.

A kind 5 never hides an address record, K_ADDR, so the record and its proof
stay and its address still counts.

A kind 5 does not hide a patron proof, K_PAT, from visible() either: its
reader applies its own rule, and self_read_deletions() names the kind 5
events that name one, so the reader gets them.

An event whose expiration tag holds a time at or before now is gone, and so
is an event whose expiration tag is not a whole number of seconds. No event
of a kind the Fuzz text reads expires, for the reason UNEXPIRED gives. An
event of any other kind keeps NIP-40's reading.

This module maps the tag letters e, a and expiration, and nothing else does.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field

from .. import _fuzz as fuzz
from . import register
from .nip01 import JsonObject
from .tags import address_of, first, identifier, occurrences, values

DELETION = 5  # NIP-09
# Kinds a kind 5 never hides and an expiration never removes: the address
# record.
KEPT = frozenset({fuzz.ADDRESS_KIND})
# Kinds a kind 5 hides by coordinate alone, never by event id: the
# publication and the set the Fuzz text reads as a publication list.
SET = 30003  # NIP-51
BY_COORDINATE = frozenset({fuzz.PUBLICATION_KIND, SET})
# Kinds the Fuzz text reads that an expiration never removes, beside KEPT
# and SELF_READ: no answer of the text reads an expiration tag, so an expired
# event still counts. The deletion request is one, so an expired kind 5 still
# reaches a patron proof's reader.
UNEXPIRED = frozenset({fuzz.PUBLICATION_KIND, SET, DELETION})
# Kinds whose reader applies a kind 5 itself: the patron proof.
SELF_READ = frozenset({fuzz.PATRON_PROOF_KIND})
HEX64 = frozenset("0123456789abcdef")


@dataclass
class Deletions:
    """What kind 5 events hide, per publisher."""

    # (publisher, event id)
    ids: set[tuple[str, str]] = field(default_factory=set)
    # coordinate kind:pubkey:d to the newest deletion's created_at
    coordinates: dict[str, int] = field(default_factory=dict)


def is_id(value: str) -> bool:
    return len(value) == 64 and set(value) <= HEX64


def own_coordinate(value: str, publisher: str) -> bool:
    _, _, rest = value.partition(":")
    return rest.partition(":")[0] == publisher


def deletions(events: Iterable[JsonObject]) -> Deletions:
    """What the kind 5 events among events hide."""
    found = Deletions()
    for event in events:
        if event["kind"] != DELETION:
            continue
        publisher = event["pubkey"]
        for value in values(event["tags"], "e"):
            found.ids.add((publisher, value))
        for value in values(event["tags"], "a"):
            if own_coordinate(value, publisher):
                held = found.coordinates.get(value, -1)
                found.coordinates[value] = max(held, event["created_at"])
    return found


def withdrawn(events: Iterable[JsonObject], kind: int) -> frozenset[str]:
    """The coordinates of the publications of kind, the publication kind,
    that their own key withdrew, as Fuzz Publishing, Withdrawn reads it: a kind 5 of
    that key names the coordinate in an a tag, character for character
    (Fuzz Publishing, Withdrawal), at or after the created_at of the latest version among events
    that is a publication, the same second included (Fuzz Publishing, Withdrawn). A
    version is a publication when it holds exactly one d tag, of 64
    lowercase hex characters (Fuzz Publishing, Publication), so events must hold the versions
    read, as a query's do. A coordinate with no publication among events is
    not withdrawn, and a kind 5 that names an event only by id withdraws
    nothing."""
    events = list(events)
    found = deletions(events)
    latest: dict[str, int] = {}
    for event in events:
        if event["kind"] != kind or not is_publication(event):
            continue
        at = coordinate(event)
        latest[at] = max(latest.get(at, event["created_at"]), event["created_at"])
    return frozenset(
        at for at, created_at in latest.items() if created_at <= found.coordinates.get(at, -1)
    )


def is_publication(event: JsonObject) -> bool:
    """The event holds exactly one d tag, a tag with no value counted, and
    its value is 64 lowercase hex characters, a file's SHA-256 (Fuzz Publishing, Publication)."""
    return occurrences(event["tags"], "d") == 1 and is_id(identifier(event))


def coordinate(event: JsonObject) -> str:
    address = address_of(event)
    return f"{address.kind}:{address.pubkey}:{address.identifier}"


def hidden(event: JsonObject, found: Deletions) -> bool:
    """True if a kind 5 by the event's own publisher deletes it, and its kind is
    not one a deletion leaves standing: by a coordinate covering it, or by
    its event id when its kind is not one hidden by coordinate alone."""
    if event["kind"] in KEPT:
        return False
    if event["kind"] not in BY_COORDINATE and (event["pubkey"], event["id"]) in found.ids:
        return True
    deleted_at = found.coordinates.get(coordinate(event))
    return deleted_at is not None and event["created_at"] <= deleted_at


def expiring(event: JsonObject) -> bool:
    """True if the event carries an expiration tag, whatever its time."""
    return first(event["tags"], "expiration") is not None


def expired(event: JsonObject, now: int) -> bool:
    """True if the event carries an expiration at or before now, or a bad one."""
    value = first(event["tags"], "expiration")
    if value is None:
        return False
    if not (value.isascii() and value.isdigit()):
        return True
    return int(value) <= now


def visible(events: Iterable[JsonObject], now: int) -> list[JsonObject]:
    """The events neither deleted by their publisher nor expired, in order.

    A KEPT kind is neither: a deletion and an expiration leave it standing.
    A SELF_READ kind is left to its reader's deletion rule, and an expiration
    leaves it standing too. An UNEXPIRED kind is hidden by a deletion alone."""
    events = list(events)
    found = deletions(events)

    def gone(event: JsonObject) -> bool:
        if event["kind"] in KEPT or event["kind"] in SELF_READ:
            return False
        if hidden(event, found):
            return True
        return event["kind"] not in UNEXPIRED and expired(event, now)

    return [event for event in events if not gone(event)]


def self_read_deletions(events: Iterable[JsonObject]) -> set[str]:
    """The ids of the kind 5 events among events that name a SELF_READ event
    of their own publisher there, by id or by coordinate, so its reader gets them."""
    events = list(events)
    held = [e for e in events if e["kind"] in SELF_READ]
    ids = {(e["pubkey"], e["id"]) for e in held}
    coordinates = {coordinate(e) for e in held}
    found = set()
    for event in events:
        if event["kind"] != DELETION:
            continue
        publisher = event["pubkey"]
        if any((publisher, value) in ids for value in values(event["tags"], "e")) or any(
            own_coordinate(value, publisher) and value in coordinates
            for value in values(event["tags"], "a")
        ):
            found.add(event["id"])
    return found


def check_deletion(event: JsonObject) -> str | None:
    """Why a signed kind 5 is refused, or None. It names only its publisher's events."""
    ids = values(event["tags"], "e")
    coordinates = values(event["tags"], "a")
    if not ids and not coordinates:
        return "a deletion names at least one e or a tag"
    if not all(is_id(value) for value in ids):
        return "an e tag holds a 64 character hex event id"
    if not all(own_coordinate(value, event["pubkey"]) for value in coordinates):
        return "a deletion names only the signer's own coordinates"
    return None


register(DELETION, "deletion", check_deletion)
