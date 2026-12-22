"""NIP-19: the text a Fuzz client shows a key, an event and an addressable
event as, which nostr-sdk reads and writes.

An npub holds a key and a note an event id. An nprofile, an nevent and an
naddr hold a key, an event id or a coordinate with the relays where it is
more likely found, as an Nprofile, an Nevent and an Naddr. Each form has its
writer, named for it, and its reader, from_ and its name, which returns its
value or raises RefusedError. An nsec and an ncryptsec are not read: the
library holds no key, and a secret key's text is refused by its shape alone,
before nostr-sdk sees it. No message holds the text given.

A reader takes the text as NIP-19 writes it: lower case, with no nostr:
before it (NIP-21), and at most 1023 characters, the most nostr-sdk reads
and writes, below the 5000 NIP-19 asks. A writer refuses a value whose text
would be longer. A TLV NIP-19 does not define is skipped, and so is a relay
that is not a relay URL in an nprofile or an naddr, but nostr-sdk refuses an
nevent that holds one. A relay reads back in nostr-sdk's normal form, so an
Nprofile written with wss://Relay.Example reads back with
wss://relay.example.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from nostr_sdk import Coordinate as SdkCoordinate
from nostr_sdk import EventId as SdkEventId
from nostr_sdk import (
    Kind,
    Nip19,
    Nip19Coordinate,
    Nip19Enum,
    Nip19Event,
    Nip19Profile,
    NostrSdkError,
    PublicKey,
    RelayUrl,
)

from .model.values import (
    LARGEST_KIND,
    Coordinate,
    EventId,
    Key,
    RefusedError,
    coordinate,
    coordinate_of,
    event_id,
    hex64,
    parts_of,
    refused,
)

# The longest text nostr-sdk reads or writes.
LONGEST: Final[int] = 1023

# The bytes of a TLV that holds a key or an event id, and of one that holds a kind.
KEY_TLV: Final[int] = 34
KIND_TLV: Final[int] = 6


@dataclass(frozen=True)
class Nprofile:
    """A profile: its key, and the relays where it is more likely found."""

    key: Key
    relays: tuple[str, ...] = ()


@dataclass(frozen=True)
class Nevent:
    """An event: its id, the relays where it is more likely found, and its
    author and kind when the text names them."""

    id: EventId
    relays: tuple[str, ...] = ()
    author: Key | None = None
    kind: int | None = None


@dataclass(frozen=True)
class Naddr:
    """An addressable or replaceable event: its coordinate, and the relays
    where it is more likely found."""

    coordinate: Coordinate
    relays: tuple[str, ...] = ()


def npub(key: Key) -> str:
    """The npub of a key, or RefusedError."""
    return written("npub", 32, lambda: public_key(key).to_bech32())


def note(id: EventId) -> str:
    """The note of an event id, or RefusedError."""
    return written("note", 32, lambda: SdkEventId.parse(event_id(id)).to_bech32())


def nprofile(profile: Nprofile) -> str:
    """The nprofile of a profile, or RefusedError."""
    key = public_key(profile.key)
    relays = relay_urls(profile.relays)
    return written(
        "nprofile", KEY_TLV + size_of(relays), lambda: Nip19Profile(key, relays).to_bech32()
    )


def nevent(event: Nevent) -> str:
    """The nevent of an event, or RefusedError."""
    if event.kind is not None and not 0 <= event.kind <= LARGEST_KIND:
        raise RefusedError(f"nevent: the kind is not a whole number from 0 to {LARGEST_KIND}")
    author = None if event.author is None else public_key(event.author)
    kind = None if event.kind is None else Kind(event.kind)
    relays = relay_urls(event.relays)
    size = KEY_TLV + size_of(relays)
    size += (0 if author is None else KEY_TLV) + (0 if kind is None else KIND_TLV)
    return written(
        "nevent",
        size,
        lambda: Nip19Event(SdkEventId.parse(event_id(event.id)), author, kind, relays).to_bech32(),
    )


def naddr(address: Naddr) -> str:
    """The naddr of an addressable or replaceable event, or RefusedError."""
    kind, signer, d = parts_of(coordinate(address.coordinate))
    author = public_key(signer)
    relays = relay_urls(address.relays)
    size = 2 + len(d.encode("utf-8", "replace")) + KEY_TLV + KIND_TLV + size_of(relays)
    return written(
        "naddr",
        size,
        lambda: Nip19Coordinate(SdkCoordinate(Kind(kind), author, d), relays).to_bech32(),
    )


def from_npub(text: str) -> Key:
    """The key an npub holds, or RefusedError."""
    key = Key(read(text, "npub", Nip19Enum.PUBKEY).npub.to_hex())
    if npub(key) != text.lower():  # nostr-sdk reads a bech32m checksum too
        raise RefusedError(f"not {form_of('npub')}")
    return key


def from_note(text: str) -> EventId:
    """The event id a note holds, or RefusedError."""
    id = EventId(read(text, "note", Nip19Enum.NOTE).event_id.to_hex())
    if note(id) != text.lower():  # nostr-sdk reads a bech32m checksum too
        raise RefusedError(f"not {form_of('note')}")
    return id


def from_nprofile(text: str) -> Nprofile:
    """The profile an nprofile holds, or RefusedError."""
    found = read(text, "nprofile", Nip19Enum.PROFILE).nprofile
    return Nprofile(Key(found.public_key().to_hex()), relay_texts(found.relays()))


def from_nevent(text: str) -> Nevent:
    """The event an nevent holds, or RefusedError."""
    found = read(text, "nevent", Nip19Enum.EVENT).event
    author = found.author()
    kind = found.kind()
    return Nevent(
        EventId(found.event_id().to_hex()),
        relay_texts(found.relays()),
        None if author is None else Key(author.to_hex()),
        None if kind is None else kind.as_u16(),
    )


def from_naddr(text: str) -> Naddr:
    """The addressable or replaceable event an naddr holds, or RefusedError."""
    found = read(text, "naddr", Nip19Enum.ADDR).coordinate
    at = found.coordinate()
    return Naddr(
        coordinate_of(at.kind().as_u16(), Key(at.public_key().to_hex()), at.identifier()),
        relay_texts(found.relays()),
    )


def form_of(prefix: str) -> str:
    """The form named with its article: a note, an npub."""
    return f"a {prefix}" if prefix == "note" else f"an {prefix}"


def read[T](text: str, prefix: str, variant: type[T]) -> T:
    """What text holds as the form prefix names, or RefusedError. Text of
    another prefix, a secret key's among them, never reaches nostr-sdk."""
    if len(text) <= LONGEST and text.startswith(prefix + "1"):
        try:
            found = Nip19.from_bech32(text).as_enum()
        except NostrSdkError, UnicodeEncodeError:
            found = None
        if isinstance(found, variant):
            return found
    raise refused(prefix, text, form_of(prefix)) from None


def written(prefix: str, size: int, write: Callable[[], str]) -> str:
    """The text write gives of size bytes, or RefusedError when it would be
    longer than nostr-sdk reads or nostr-sdk cannot write it. nostr-sdk's own
    error for a text too long does not say so, so its length is counted
    first: the prefix, the 1, a character for each 5 bits and the 6 of the
    checksum."""
    if len(prefix) + 1 + (8 * size + 4) // 5 + 6 > LONGEST:
        raise RefusedError(f"{prefix}: longer than {LONGEST} characters, the most nostr-sdk reads")
    try:
        return write()
    except NostrSdkError, UnicodeEncodeError:
        raise RefusedError(f"{prefix}: not a value {form_of(prefix)} holds") from None


def public_key(key: Key) -> PublicKey:
    try:
        return PublicKey.parse(hex64(key, "key"))
    except NostrSdkError:
        raise RefusedError("key: not a public key") from None


def relay_urls(relays: tuple[str, ...]) -> list[RelayUrl]:
    try:
        return [RelayUrl.parse(relay) for relay in relays]
    except NostrSdkError, UnicodeEncodeError:
        raise RefusedError("relay: not a relay URL") from None


def size_of(relays: list[RelayUrl]) -> int:
    """The bytes the TLVs of relays take."""
    return sum(2 + len(str(relay).encode()) for relay in relays)


def relay_texts(relays: list[RelayUrl]) -> tuple[str, ...]:
    return tuple(str(relay) for relay in relays)
