"""Tag reading shared by every area module.

Tags are lists of strings, as nip01.well_formed checks. Each helper reads by
tag name and never by place beyond the value, so an unknown extra element
is ignored.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from ..model.values import RefusedError
from .nip01 import JsonObject, nostr_key

# The last second datetime can format, 9999-12-31 23:59:59 UTC. A time tag
# past it would raise in every client that formats it, so no validator admits one.
MAX_TIME = 253402300799


def unix_time(value: str | None) -> int | None:
    """A unix time in seconds from a tag value, 0 to MAX_TIME, or None."""
    if value is None or not (value.isascii() and value.isdigit()) or len(value) > 12:
        return None
    found = int(value)
    return found if found <= MAX_TIME else None


def tags_of(raw: Mapping[str, object]) -> list[list[str]]:
    """The tags of an event as lists of text; anything that is not a list is
    skipped, so an event read as JSON is typed before a helper reads it."""
    found = raw.get("tags")
    held = found if isinstance(found, list) else []
    return [[str(value) for value in tag] for tag in held if isinstance(tag, list)]


def first(tags: list[list[str]], name: str) -> str | None:
    """The value of the first tag called name, or None."""
    for tag in tags:
        if tag and tag[0] == name:
            return tag[1] if len(tag) > 1 else None
    return None


def values(tags: list[list[str]], name: str) -> list[str]:
    """The values of every tag called name with a value, in order."""
    return [tag[1] for tag in tags if len(tag) > 1 and tag[0] == name]


def occurrences(tags: list[list[str]], name: str) -> int:
    """How many tags are called name, with a value or without one.

    A rule that asks for exactly one tag counts ["d"] as a d tag, so a
    second d with no value still makes two.
    """
    return sum(1 for tag in tags if tag and tag[0] == name)


def newest(events: Iterable[JsonObject], key: Callable[[JsonObject], object]) -> list[JsonObject]:
    """The newest event per key, a created_at tie going to the lowest id (NIP-01).

    Events whose key is None are dropped.
    """
    kept: dict[object, JsonObject] = {}
    for event in events:
        event_key = key(event)
        if event_key is None:
            continue
        held = kept.get(event_key)
        if held is None or (event["created_at"], held["id"]) > (held["created_at"], event["id"]):
            kept[event_key] = event
    return list(kept.values())


# NIP-01 kinds run from 0 to 65535.
MAX_KIND = 65535


@dataclass(frozen=True)
class EventAddress:
    """An addressable event's kind, its key as lowercase hex and its d."""

    kind: int
    pubkey: str
    identifier: str
    relays: tuple[str, ...] = ()


def identifier(event: JsonObject) -> str:
    """The d value of an event. A missing d reads as the empty string (NIP-01)."""
    return first(event["tags"], "d") or ""


def coordinate(address: EventAddress) -> str:
    """The a tag value kind:pubkey:d of an addressable event."""
    return f"{address.kind}:{address.pubkey}:{address.identifier}"


def parse_coordinate(value: str) -> EventAddress:
    """The address an a tag value names. The d part may hold colons. Raises ValueError."""
    kind, sep, rest = value.partition(":")
    pubkey, sep2, d = rest.partition(":")
    if not (sep and sep2 and kind.isascii() and kind.isdigit() and len(kind) <= 5):
        raise RefusedError("an a tag value is kind:pubkey:d")
    if int(kind) > MAX_KIND or len(pubkey) != 64 or pubkey != pubkey.lower():
        raise RefusedError("an a tag value is kind:pubkey:d")
    return EventAddress(int(kind), nostr_key(pubkey), d)


def address_of(event: JsonObject) -> EventAddress:
    """The coordinate of an addressable or replaceable event."""
    return EventAddress(event["kind"], event["pubkey"], identifier(event))
