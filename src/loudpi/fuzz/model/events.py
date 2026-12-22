"""The signed events of Fuzz, one frozen class each, and their parser.

The Fuzz text's glossary names signed events in PascalCase and nothing else: an
AddressRecord, a Publication, a Withdrawal, a PatronProof and a NostrSet
(NIP-51's bookmark set). Each class here holds one Nostr event whose id and
signature hold (NIP-01) and whose tags have the shape Fuzz reads, already
parsed into the model's values. Nothing derived is held: whether a
publication is withdrawn, or a set a publication list, is a function in
loudpi.fuzz.model.terms of everything a Fuzz client has seen.

event() is the edge. It takes one Nostr event as JSON and the Bitcoin
network whose chain is read, and returns its class, None for an event Fuzz
does not read, or raises RefusedError with the reason when the event is of
a kind Fuzz reads and does not hold. An address record holds only when its
Bitcoin address is a string of that network (Definitions And Test Vectors, Bitcoin address).

The shapes of the events Fuzz adds are those of the Fuzz text's test vectors
(https://cassius66.com/posts/fuzz/test-vectors.md), and their kinds the numbers the
text fixes, written once in loudpi.fuzz._fuzz:

- address record: a `bitcoin` tag with the Bitcoin address and a `bip322`
  tag with the Bitcoin address's BIP-322 signature of record_message(key),
  "Fuzz: " and the key in lowercase hex (fixed for good)
- publication: a `d` tag with the file's hash
- withdrawal: a deletion request (NIP-09), its `a` tags coordinates
- patron proof: a `d` tag with the txid
- set: kind 30003, its `a` tags its public items
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .. import _fuzz as fuzz
from ..events import nip01
from . import bip322, values
from .curve import Curve
from .values import (
    BitcoinAddress,
    BitcoinNetwork,
    Coordinate,
    EventId,
    FileHash,
    Key,
    RefusedError,
    Seconds,
    Txid,
)

DELETION_REQUEST = 5  # NIP-09
SET = 30003  # NIP-51, the bookmark set
D = "d"  # NIP-01, an addressable event's d
A = "a"  # NIP-01, a coordinate
BITCOIN = "bitcoin"  # Fuzz, the address record's Bitcoin address
BIP322 = "bip322"  # Fuzz, the address record's BIP-322 signature
# What the Bitcoin address signs is this prefix, then the key in lowercase
# hex, so a signature made for another use never counts.
RECORD_PREFIX = "Fuzz: "


def record_message(key: Key) -> bytes:
    """What an address record's Bitcoin address signs for key: exactly
    "Fuzz: " and the key in lowercase hex."""
    return (RECORD_PREFIX + key).encode("ascii")


@dataclass(frozen=True)
class AddressRecord:
    """The Nostr key signs "my Bitcoin address is A", and A signs "I belong
    to this key" in a BIP-322 signature that holds. chain is the network
    whose string named A: the script names none, so only chain keeps the
    record out of a View of another network."""

    id: EventId
    key: Key
    created_at: Seconds
    chain: BitcoinNetwork
    bitcoin_address: BitcoinAddress


@dataclass(frozen=True)
class Publication:
    """One signed version of "this file is mine, pay me".
    Its d is the file's hash, so its coordinate is kind:key:hash."""

    id: EventId
    key: Key
    created_at: Seconds
    file: FileHash
    coordinate: Coordinate


@dataclass(frozen=True)
class Withdrawal:
    """A deletion request (NIP-09), held for the coordinates its `a` tags
    name. It withdraws each publication of its own key it names, and
    the same request deletes its key's sets; a deletion request
    by event id is ignored, so no event id is held."""

    id: EventId
    key: Key
    created_at: Seconds
    coordinates: frozenset[Coordinate]


@dataclass(frozen=True)
class PatronProof:
    """The Nostr key signs "this transaction is mine"."""

    id: EventId
    key: Key
    created_at: Seconds
    txid: Txid


@dataclass(frozen=True)
class NostrSet:
    """One version of a kind 30003 set (NIP-51). Its items are its public `a`
    tags that are coordinates, in order; private items are never read."""

    id: EventId
    key: Key
    created_at: Seconds
    coordinate: Coordinate
    items: tuple[Coordinate, ...]


type SignedEvent = AddressRecord | Publication | Withdrawal | PatronProof | NostrSet


def event(
    raw: Mapping[str, object], chain: BitcoinNetwork, curve: Curve | None = None
) -> SignedEvent | None:
    """The signed event raw holds, read on chain's network, None when Fuzz
    does not read its kind, or RefusedError when its id or signature does
    not hold or its tags are not the shape Fuzz reads."""
    kind = raw.get("kind")
    read = (DELETION_REQUEST, SET, fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND)
    if type(kind) is not int or kind not in read:
        return None
    problem = nip01.problem(dict(raw))
    if problem is not None:
        # Not the id it gives: it does not hold, so it may be any text, a
        # secret key passed by mistake among them.
        raise RefusedError(f"an event: {problem}") from None
    signed = _Signed.of(raw)
    try:
        return signed.read(kind, chain, curve)
    except RefusedError as error:
        raise RefusedError(f"event {signed.id}: {error}") from error


def held(
    raw: Mapping[str, object], chain: BitcoinNetwork, curve: Curve | None = None
) -> SignedEvent | None:
    """event(), with None also for an event that does not hold: what a Fuzz
    client reads of one event, since one that does not hold counts for
    nothing."""
    try:
        return event(raw, chain, curve)
    except RefusedError:
        return None


def record_address(raw: Mapping[str, object], chain: BitcoinNetwork) -> BitcoinAddress | None:
    """The Bitcoin address an address record's one bitcoin tag names, or None,
    with no signature checked."""
    tags = raw.get("tags")
    if not isinstance(tags, list):
        return None
    named = [t[1] for t in tags if isinstance(t, list) and len(t) > 1 and t[0] == BITCOIN]
    if len(named) != 1:
        return None
    try:
        return values.bitcoin_address(str(named[0]), chain)
    except RefusedError:
        return None


def held_events(raws: Iterable[Mapping[str, object]], chain: BitcoinNetwork) -> list[SignedEvent]:
    """Each signed event Fuzz reads among raws that holds on chain's network, in order."""
    return [found for raw in raws if (found := held(raw, chain)) is not None]


@dataclass(frozen=True)
class _Signed:
    """The fields of a Nostr event whose id and signature hold."""

    id: EventId
    key: Key
    created_at: Seconds
    tags: tuple[tuple[str, ...], ...]

    @staticmethod
    def of(raw: Mapping[str, object]) -> _Signed:
        created_at, tags = raw["created_at"], raw["tags"]
        if type(created_at) is not int or not isinstance(tags, list):
            raise RefusedError(f"event {raw.get('id')!r}: malformed")
        return _Signed(
            id=values.event_id(str(raw["id"])),
            key=values.key(str(raw["pubkey"])),
            created_at=Seconds(created_at),
            tags=tuple(tuple(str(value) for value in tag) for tag in tags),
        )

    def values_of(self, name: str) -> list[str]:
        """The value of each tag called name, in order, and the empty string
        for one with no value: a tag with no value is still a tag, and counts
        wherever a rule asks for exactly one."""
        return [tag[1] if len(tag) >= 2 else "" for tag in self.tags if tag and tag[0] == name]

    def one(self, name: str) -> str:
        """The value of the one tag called name, or RefusedError."""
        found = self.values_of(name)
        if len(found) != 1:
            raise RefusedError(f"{len(found)} {name} tags, not one")
        return found[0]

    def d(self) -> str:
        """NIP-01's d: the first d tag's value, and empty when that tag has
        no value or there is none, as NIP-33 reads it."""
        found = self.values_of(D)
        return found[0] if found else ""

    def coordinates(self) -> list[Coordinate]:
        """Each `a` tag that is a coordinate, in order; any other is skipped."""
        found = []
        for text in self.values_of(A):
            try:
                found.append(values.coordinate(text))
            except RefusedError:
                continue
        return found

    def read(self, kind: int, chain: BitcoinNetwork, curve: Curve | None) -> SignedEvent:
        if kind == fuzz.PUBLICATION_KIND:
            file = values.file_hash(self.one(D))
            at = values.coordinate_of(kind, self.key, file)
            return Publication(self.id, self.key, self.created_at, file, at)
        if kind == fuzz.ADDRESS_KIND:
            text, signature = self.one(BITCOIN), self.one(BIP322)
            bitcoin_address = values.bitcoin_address(text, chain)
            message = record_message(self.key)
            if not bip322.signs_bitcoin(bitcoin_address, message, signature, curve):
                raise RefusedError(f"{text}'s BIP-322 signature does not hold")
            return AddressRecord(self.id, self.key, self.created_at, chain, bitcoin_address)
        if kind == fuzz.PATRON_PROOF_KIND:
            return PatronProof(self.id, self.key, self.created_at, values.txid(self.one(D)))
        if kind == SET:
            at = values.coordinate_of(kind, self.key, self.d())
            return NostrSet(self.id, self.key, self.created_at, at, tuple(self.coordinates()))
        if kind == DELETION_REQUEST:
            return Withdrawal(self.id, self.key, self.created_at, frozenset(self.coordinates()))
        raise RefusedError(f"kind {kind} is not a kind Fuzz reads")
