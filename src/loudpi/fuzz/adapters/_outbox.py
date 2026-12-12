"""Relay lists: NIP-65 kind 10002 and NIP-17 kind 10050.

A kind 10002 names the relays a key writes to and reads from, one r tag per
relay. An r tag without a marker means both; "read" or "write" means one.
A Fuzz client reads a key's write relays as its outbox and publishes the key's events
there too. A kind 10050 names the relays where a key takes NIP-17 wraps, one
relay tag per relay; a kind 1059 wrap also goes to the recipient's list.

Both are replaceable: the newest event per key counts, a created_at tie
going to the lowest id. URLs are compared in a normal form: scheme and host
in lowercase, a lone trailing slash dropped. A URL that is not ws or wss,
or that carries credentials, is ignored when read and refused when published.

This module maps the tag letters r, relay and p to names, and nothing else does.
"""

from collections.abc import Iterable

from ..events import register
from ..events.nip01 import JsonObject
from ..events.tags import newest, values
from ..model.values import RefusedError
from ..network import relay_url

RELAY_LIST = 10002  # NIP-65
INBOX = 10050  # NIP-17
WRAP = 1059  # NIP-59

READ = "read"
WRITE = "write"
MARKERS = (READ, WRITE)
# A relay list naming more relays than this is refused.
MAX_RELAYS = 30


def unique(urls: Iterable[str | None]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(url for url in urls if url))


def marked(event: JsonObject) -> list[tuple[str, str | None]]:
    """Each r tag of a kind 10002 as (normal URL, marker or None), bad URLs left out."""
    found = []
    for tag in event["tags"]:
        if len(tag) > 1 and tag[0] == "r":
            url = relay_url(tag[1])
            if url is not None:
                found.append((url, tag[2] if len(tag) > 2 and tag[2] in MARKERS else None))
    return found


def write_relays(event: JsonObject) -> tuple[str, ...]:
    """The relays a kind 10002 says its key writes to, in tag order."""
    return unique(url for url, marker in marked(event) if marker in (None, WRITE))


def read_relays(event: JsonObject) -> tuple[str, ...]:
    """The relays a kind 10002 says its key reads from, in tag order."""
    return unique(url for url, marker in marked(event) if marker in (None, READ))


def inbox_relays(event: JsonObject) -> tuple[str, ...]:
    """The relays a kind 10050 names for NIP-17 wraps, in tag order."""
    return unique(relay_url(url) for url in values(event["tags"], "relay"))


def newest_lists(events: Iterable[JsonObject], kind: int) -> dict[str, JsonObject]:
    """The newest list of kind per key. Events of other kinds are skipped."""
    lists = newest((e for e in events if e["kind"] == kind), lambda event: event["pubkey"])
    return {event["pubkey"]: event for event in lists}


def outboxes(events: Iterable[JsonObject]) -> dict[str, tuple[str, ...]]:
    """Each key's write relays, from its newest kind 10002."""
    return {key: write_relays(event) for key, event in newest_lists(events, RELAY_LIST).items()}


def inboxes(events: Iterable[JsonObject]) -> dict[str, tuple[str, ...]]:
    """Each key's NIP-17 relays, from its newest kind 10050."""
    return {key: inbox_relays(event) for key, event in newest_lists(events, INBOX).items()}


def recipients(event: JsonObject) -> tuple[str, ...]:
    """The keys a kind 1059 wrap is addressed to, from its p tags."""
    return tuple(dict.fromkeys(values(event["tags"], "p")))


def relay_list_template(
    both: Iterable[str], read: Iterable[str] = (), write: Iterable[str] = (), created_at: int = 0
) -> JsonObject:
    """The unsigned kind 10002 for these relays. Raises ValueError on a bad URL."""
    tags: list[list[str]] = []
    seen: set[str] = set()
    for urls, marker in ((both, None), (write, WRITE), (read, READ)):
        for url in urls:
            found = relay_url(url)
            if found is None:
                raise RefusedError(f"{url!r} is not a ws or wss relay URL")
            if found in seen:
                continue
            seen.add(found)
            tags.append(["r", found] if marker is None else ["r", found, marker])
    return {"kind": RELAY_LIST, "created_at": created_at, "tags": tags, "content": ""}


def inbox_template(relays: Iterable[str], created_at: int = 0) -> JsonObject:
    """The unsigned kind 10050 for these relays. Raises ValueError on a bad URL."""
    tags = []
    for url in relays:
        found = relay_url(url)
        if found is None:
            raise RefusedError(f"{url!r} is not a ws or wss relay URL")
        if ["relay", found] not in tags:
            tags.append(["relay", found])
    return {"kind": INBOX, "created_at": created_at, "tags": tags, "content": ""}


def split(event: JsonObject | None) -> dict[str, tuple[str, ...]]:
    """The relays of a kind 10002 by marker: both, read and write."""
    found: dict[str, list[str]] = {"both": [], READ: [], WRITE: []}
    for url, marker in marked(event) if event is not None else []:
        found[marker or "both"].append(url)
    return {name: tuple(urls) for name, urls in found.items()}


def check_relay_list(event: JsonObject) -> str | None:
    """Why a signed kind 10002 is refused, or None."""
    tags = [tag for tag in event["tags"] if tag and tag[0] == "r"]
    if len(tags) > MAX_RELAYS:
        return f"a relay list names at most {MAX_RELAYS} relays"
    for tag in tags:
        if len(tag) < 2 or relay_url(tag[1]) is None:
            return "every r tag holds a ws or wss URL without credentials"
        if len(tag) > 2 and tag[2] not in MARKERS:
            return "an r tag marker is read or write"
    if event["content"]:
        return "a relay list has empty content"
    return None


def check_inbox(event: JsonObject) -> str | None:
    """Why a signed kind 10050 is refused, or None."""
    tags = [tag for tag in event["tags"] if tag and tag[0] == "relay"]
    if len(tags) > MAX_RELAYS:
        return f"an inbox list names at most {MAX_RELAYS} relays"
    if any(len(tag) < 2 or relay_url(tag[1]) is None for tag in tags):
        return "every relay tag holds a ws or wss URL without credentials"
    return None


register(RELAY_LIST, "relay list", check_relay_list)
register(INBOX, "message relays", check_inbox)
