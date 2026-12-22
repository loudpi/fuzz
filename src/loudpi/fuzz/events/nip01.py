"""A signed Nostr event as NIP-01 defines it: its serialization, its id, its
shape and its signature check, which nostr-sdk makes.

The id stays here: nostr-sdk 0.45.2 escapes a control character outside
NIP-01's seven, a bell among them, as \\u0007, so its id differs from NIP-01's
and nak's for such content (tests/test_events.py, the BIP-340 fixtures).

This is the pure core's part of Nostr: what an event is, with no relay. The
relay client, loudpi.fuzz.nostr, reads and sends events and checks each one here;
loudpi.fuzz.model reads events checked here and imports no client.
nostr-sdk loads in the first call that needs it (loudpi.fuzz.model.values).
"""

import hashlib
import json
import re
from typing import Any, TypeIs

from .. import bip340
from ..model.values import RefusedError

# A JSON object as json.loads gives it, a Nostr event or filter among them,
# before any check: its values are Any until a check reads them.
type JsonObject = dict[str, Any]

HEX64 = re.compile(r"[0-9a-f]{64}")
HEX128 = re.compile(r"[0-9a-f]{128}")

# NIP-01 escapes exactly these seven characters. All others go out verbatim as UTF-8.
NIP01 = {
    '"': '\\"',
    "\\": "\\\\",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\b": "\\b",
    "\f": "\\f",
}
ESCAPES = str.maketrans(NIP01)


def serialize(event: JsonObject) -> bytes:
    """The NIP-01 serialization [0, pubkey, created_at, kind, tags, content] as UTF-8.

    The event must be well formed. A lone surrogate raises UnicodeEncodeError.
    """

    def quote(text: str) -> str:
        return '"' + text.translate(ESCAPES) + '"'

    tags = ",".join("[" + ",".join(quote(value) for value in tag) + "]" for tag in event["tags"])
    text = (
        f"[0,{quote(event['pubkey'])},{event['created_at']},{event['kind']},"
        f"[{tags}],{quote(event['content'])}]"
    )
    return text.encode("utf-8")


def nostr_key(text: str) -> str:
    """The lowercase hex of a Nostr key given as hex in any case or as an
    npub, which nostr-sdk decodes, surrounding space ignored; else ValueError,
    which never holds the text. The key must name a point on the curve,
    checked here: nostr-sdk 0.45.2 takes an x with no point."""
    found = text.strip().lower()
    if found.startswith("npub1"):
        from nostr_sdk import NostrSdkError, PublicKey

        try:
            found = PublicKey.parse(found).to_hex()
        except NostrSdkError:
            found = ""
    if not HEX64.fullmatch(found) or bip340.lift_x(int(found, 16)) is None:
        raise RefusedError("a key is 64 hex characters or an npub, on the curve") from None
    return found


def npub(key: str) -> str:
    """The NIP-19 npub of a key given as hex; ValueError as nostr_key()."""
    from nostr_sdk import PublicKey

    return PublicKey.parse(nostr_key(key)).to_bech32()


def event_id(event: JsonObject) -> str:
    """The NIP-01 id of a well formed event, as lowercase hex."""
    return hashlib.sha256(serialize(event)).hexdigest()


def id_holds(event: JsonObject) -> bool:
    """True if the event id matches its NIP-01 serialization."""
    return bool(event["id"] == event_id(event))


def is_count(value: object) -> TypeIs[int]:
    return type(value) is int and value >= 0


def well_formed(event: object) -> TypeIs[JsonObject]:
    """True if event has the NIP-01 fields with the right types."""
    if not isinstance(event, dict):
        return False
    tags = event.get("tags")
    return (
        isinstance(event.get("id"), str)
        and HEX64.fullmatch(event["id"]) is not None
        and isinstance(event.get("pubkey"), str)
        and HEX64.fullmatch(event["pubkey"]) is not None
        and isinstance(event.get("sig"), str)
        and HEX128.fullmatch(event["sig"]) is not None
        and is_count(event.get("created_at"))
        and is_count(event.get("kind"))
        and event["kind"] <= 65535
        and isinstance(tags, list)
        and all(
            isinstance(tag, list) and tag and all(isinstance(value, str) for value in tag)
            for tag in tags
        )
        and isinstance(event.get("content"), str)
    )


def problem(event: object) -> str | None:
    """Why an event fails NIP-01 checks, or None when its id and signature hold."""
    if not well_formed(event):
        return "malformed"
    try:
        if not id_holds(event):
            return "id mismatch"
    except UnicodeEncodeError:
        return "malformed"
    # The signature signs the id, which holds, so nostr-sdk is given no tags
    # and no content: its binding copies a text a byte at a time, 45 ms for 60 kB.
    bare = {name: event[name] for name in ("id", "pubkey", "created_at", "kind", "sig")}
    from nostr_sdk import Event, NostrSdkError

    try:
        signed = Event.from_json(json.dumps({**bare, "tags": [], "content": ""}))
    except NostrSdkError:
        return "bad signature"
    if not signed.verify_signature():
        return "bad signature"
    return None


def verify(event: object) -> bool:
    """True if the event is well formed and its id and signature hold."""
    return problem(event) is None
