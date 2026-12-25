"""The ports: the shapes an adapter fills, so any kind of server can fill a
slot of fuzz.Client (everything the library plugs in is a slot).

- ChainSource, the chain server, and what it answers: ChainTx, History,
  and Head, the newest part of a history, which kept_up brings a kept
  History up to date with.
- ChainStore, where kept.chain keeps what it read across a restart, as a
  ChainKept with a KeptBlock per block: FileStore is one.
- Relays, the Nostr relays, asked with Filters, answering a RelayAnswer
  with a RelayReport per relay read, and an Outcome per relay sent to.
- Store, a slot of the kept mode, not of fuzz.Client: the events the kept
  mode holds, added, refused and read with Follows, Added and Refused, and
  the marks of each relay's catch-up.
- Signer, which signs Nostr events with a key, and Wallet, which signs for
  a Bitcoin address: the only way the library signs anything. The caller passes
  one in per call; the library keeps none.

- BlobStore, the Blossom servers: upload, download and delete a file.

Each timeout is the seconds the call has left.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Literal, Protocol, runtime_checkable

from .model.chain import Transaction
from .model.values import (
    HEX64,
    BitcoinAddress,
    BlockHash,
    Coordinate,
    FileHash,
    Key,
    RefusedError,
    Txid,
)


@dataclass(frozen=True, slots=True)
class ChainTx:
    """A transaction as the chain server gives it, with the output each input
    spends (the server is trusted for them), the block that holds it, None
    while it is in the mempool, and that block's height and time, in
    seconds since 1970 as its header holds it, each None when the server
    gives none."""

    transaction: Transaction
    block: BlockHash | None
    height: int | None = None
    time: int | None = None


@dataclass(frozen=True, slots=True)
class History:
    """The transactions that pay or spend a Bitcoin address, and whether the
    server gave them all before the timeout."""

    transactions: tuple[ChainTx, ...]
    complete: bool


@dataclass(frozen=True, slots=True)
class Head:
    """The newest part of a Bitcoin address's history, read to bring a kept
    History up to date with kept_up. mempool holds the mempool transactions
    the server gave, which may be cut short; the next read reads them again.
    confirmed holds every confirmed transaction from the newest down to the
    oldest one read, newest first, and when whole is True it is the whole
    confirmed history. complete is False when the server did not give every
    confirmed transaction before the timeout, or the adapter could not read
    one the server gave."""

    mempool: tuple[ChainTx, ...]
    confirmed: tuple[ChainTx, ...]
    whole: bool
    complete: bool


class ChainSource(Protocol):
    """A chain server, trusted for transactions, spent outputs, the tip and
    the best chain; the library checks only its genesis."""

    def genesis(self, timeout: float) -> BlockHash: ...

    def tip(self, timeout: float) -> BlockHash: ...

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool: ...

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> History: ...

    def head(self, address: BitcoinAddress, kept: History | None, timeout: float) -> Head:
        """The newest part of address's history, read down to at least one
        confirmed transaction of kept, or the whole history with no kept
        History; complete is False when timeout ran out first."""
        ...

    def transaction(self, txid: Txid, timeout: float) -> ChainTx | None: ...

    def header(self, block: BlockHash, timeout: float) -> bytes:
        """The 80 byte header of block."""
        ...

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        """Send a signed transaction; refuse mainnet unless live is True."""
        ...


@dataclass(frozen=True, slots=True)
class KeptBlock:
    """A block of what kept.chain keeps: its height, None when the server
    gave none; its 80 byte header, None until read; its time, from the
    header once read, else as the server gave it; and whether it is on the
    best chain of the kept tip, None until asked."""

    height: int | None
    header: bytes | None
    time: int | None
    best: bool | None


@dataclass(frozen=True, slots=True)
class ChainKept:
    """What kept.chain keeps across a restart: the genesis; the tip; read,
    the time of day of the last tip read that succeeded, and day, of the
    last whole read, each in seconds since 1970; the history of each
    followed address read at the tip; each transaction a followed patron's
    proof names; and each block of those. What kept.chain is still to read
    again is kept as not known: a history due a whole read as not
    complete, a block to be asked again with best None, and a transaction
    to be read again not at all."""

    genesis: BlockHash | None
    tip: BlockHash | None
    read: float | None
    day: float
    histories: Mapping[BitcoinAddress, History]
    transactions: Mapping[Txid, ChainTx]
    blocks: Mapping[BlockHash, KeptBlock]


@runtime_checkable
class ChainStore(Protocol):
    """Where kept.chain keeps what it read, so a fresh start answers from it
    at once: chain_kept gives what keep_chain kept last, None when it kept
    nothing. A kept mode whose store is a ChainStore keeps its chain there.
    Every method may be called from any thread."""

    def chain_kept(self) -> ChainKept | None: ...

    def keep_chain(self, kept: ChainKept) -> None: ...


def kept_up(kept: History, head: Head) -> History:
    """kept, brought up to date by head, read since: the mempool first, then
    the confirmed transactions, newest first.

    The floor is head's oldest confirmed transaction. Below it kept's
    confirmed transactions stay, and in its block too, since a page may end
    inside a block; above it only head's count, so one a reorg took off the
    best chain is gone. A kept transaction that cannot be placed, outside
    the floor's block with no height, or with a floor of no height, is left
    out, and the history is then not complete. With no floor, a head out of
    time before its first chain page, every one stays. A whole head
    replaces them all. The mempool is head's, less what is confirmed. A
    reorg that reaches the floor's height or below is not seen until the
    history is read whole again.
    """
    confirmed: dict[str, ChainTx] = {tx.transaction.txid: tx for tx in head.confirmed}
    floor = head.confirmed[-1] if head.confirmed else None
    placed = True
    for tx in () if head.whole else kept.transactions:
        if tx.block is None or tx.transaction.txid in confirmed:
            continue
        if floor is None or tx.block == floor.block:
            confirmed[tx.transaction.txid] = tx
        elif tx.height is None or floor.height is None:
            placed = False
        elif tx.height < floor.height:
            confirmed[tx.transaction.txid] = tx
    pool = tuple(tx for tx in head.mempool if tx.transaction.txid not in confirmed)
    complete = head.complete and (head.whole or kept.complete) and placed
    return History((*pool, *confirmed.values()), complete)


# The events one relay gives per filter in one query, at most, unless the
# call names another cap: the default limit strfry gives.
CAP = 500


@dataclass(frozen=True, slots=True)
class Filter:
    """A NIP-01 filter: kinds, authors, tag values by tag letter, event ids,
    the oldest and newest created_at, and the events a relay gives at most.
    A field left empty or None asks nothing of it. It checks itself when
    made: RefusedError for an id that is not 64 lowercase hex characters, a
    since or until below zero, or a limit below one."""

    kinds: tuple[int, ...]
    authors: tuple[Key, ...] = ()
    tags: tuple[tuple[str, tuple[str, ...]], ...] = ()
    ids: tuple[str, ...] = ()
    since: int | None = None
    until: int | None = None
    limit: int | None = None

    def __post_init__(self) -> None:
        for id in self.ids:
            if not HEX64.fullmatch(id):
                raise RefusedError("a filter's ids are each 64 lowercase hex characters")
        for name, number in (("since", self.since), ("until", self.until)):
            if number is not None and number < 0:
                raise RefusedError(f"a filter's {name} is at least zero, not {number}")
        if self.limit is not None and self.limit < 1:
            raise RefusedError(f"a filter's limit is at least one event, not {self.limit}")

    def as_json(self) -> dict[str, object]:
        """The filter as NIP-01's JSON writes it."""
        found: dict[str, object] = {"kinds": list(self.kinds)}
        if self.ids:
            found["ids"] = list(self.ids)
        if self.authors:
            found["authors"] = list(self.authors)
        for letter, values in self.tags:
            found["#" + letter] = list(values)
        for name, number in (("since", self.since), ("until", self.until), ("limit", self.limit)):
            if number is not None:
                found[name] = number
        return found

    def capped(self, cap: int) -> Filter:
        """The filter with its limit at most cap, and cap when it has none;
        RefusedError for a cap below one."""
        if cap < 1:
            raise RefusedError(f"a cap is at least one event, not {cap}")
        return replace(self, limit=cap if self.limit is None else min(self.limit, cap))


@dataclass(frozen=True, slots=True)
class RelayReport:
    """What one relay did in one query. eose: it sent EOSE for every filter
    asked, within its limit, and no CLOSED. capped: it sent as many events as
    a filter's limit allows, or more, so it may hold more than it gave.
    error: why it failed, as the relay or the library says it, or None; a
    relay that sends CLOSED has its reason, whatever its prefix, and a
    relay with no EOSE, no error and no cap was late. ids: the events of the
    answer it sent, each once, in the order sent, at most each filter's
    limit. too_large: the kind and author of each event it sent for a filter
    that was left out for its size or its number of tags, one pair an event,
    so what it holds of them was not read. Both are as the event claims them:
    its signature is not checked. Such an event does not put its relay in the
    answer's missed; a caller looks for the kinds and keys it needs."""

    relay: str
    eose: bool
    capped: bool = False
    error: str | None = None
    ids: tuple[str, ...] = ()
    too_large: tuple[tuple[int, str], ...] = ()


@dataclass(frozen=True, slots=True)
class RelayAnswer:
    """The events the relays sent, verified and matching a filter asked,
    each once, kind 5 included, nothing hidden; the relays not read whole in
    time: those without EOSE and those capped; one report per relay tried,
    in the order tried; each outbox key with the write relays asked for
    it, from its newest relay list; and the keys and coordinates a store's
    cap dropped events of that a filter answered from the store covers."""

    events: tuple[Mapping[str, object], ...]
    missed: tuple[str, ...]
    reports: tuple[RelayReport, ...] = ()
    outboxes: tuple[tuple[Key, tuple[str, ...]], ...] = ()
    keys: tuple[Key, ...] = ()
    coordinates: tuple[Coordinate, ...] = ()


# What became of an event sent to one server: accepted; refused, with the
# server's reason; asked for NIP-42 authentication; out of time; or failed,
# the server not reached, with why after a colon when it is known, or refused
# by the host guard.
type OutcomeStatus = Literal["accepted", "refused", "auth", "timeout", "failed"]


@dataclass(frozen=True, slots=True)
class Outcome:
    """What became of one event at one server, a relay or a Blossom server."""

    server: str
    status: OutcomeStatus
    message: str


class Relays(Protocol):
    """Nostr relays: read with filters, from the relays given, the relays
    named for the one call and the write relays (NIP-65) of the outbox keys,
    at most cap events per filter and relay; and sent to the relays named,
    never one an event names."""

    def query(
        self,
        filters: Sequence[Filter],
        relays: Sequence[str],
        *,
        outbox: Sequence[Key],
        timeout: float,
        cap: int = CAP,
        named: Sequence[str] = (),
    ) -> RelayAnswer: ...

    def send(
        self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
    ) -> tuple[Outcome, ...]: ...


@dataclass(frozen=True, slots=True)
class Follows:
    """What the kept mode follows, as a store reads it for its caps: the
    program's own keys, every other key being derived; the Bitcoin
    addresses followed, as the strings that name them, bech32 in lower case;
    the set coordinates followed, their items among them; and the filters
    the program names beside the Fuzz kinds, whose events a store keeps as
    keep does."""

    keys: frozenset[Key] = frozenset()
    addresses: frozenset[str] = frozenset()
    sets: frozenset[Coordinate] = frozenset()
    extra: frozenset[Filter] = frozenset()


@dataclass(frozen=True, slots=True)
class Refused:
    """An event id a store does not hold and does not fetch again: refused
    when checked, superseded by a newer version, or dropped by a cap. place
    is where the event sits: kind:key:d for an addressable or replaceable
    event, kind:key:bitcoin:address:A for an address record naming A, and
    kind:key: for any other. too_large: refused for its size or its number of
    tags."""

    id: str
    created_at: int
    place: str
    too_large: bool = False


@dataclass(frozen=True, slots=True)
class Added:
    """What one Store.add did: the ids it took in, the ids a cap dropped,
    the key and kind of each drop that can change a key's answers, the
    coordinates whose answers a drop can change, and full when the whole
    store holds only the program's own events and dropped one."""

    kept: tuple[str, ...] = ()
    dropped: tuple[str, ...] = ()
    keys: tuple[tuple[Key, int], ...] = ()
    coordinates: tuple[Coordinate, ...] = ()
    full: bool = False


class Store(Protocol):
    """The events the kept mode holds, under its caps: add takes events
    whose id and signature already hold and that Fuzz reads, relay lists, or
    events a filter of Follows.extra matches;
    events and items answer filters from what it holds, items with the
    refused ids too, for negentropy, and too_large names what it refused for
    size; marks hold, per relay and followed
    item, the local time it was last caught up. Every method may be called
    from any thread."""

    def follow(self, follows: Follows) -> None: ...

    def add(self, events: Sequence[Mapping[str, object]]) -> Added: ...

    def refuse(self, refused: Sequence[Refused]) -> None: ...

    def events(self, filters: Sequence[Filter]) -> tuple[Mapping[str, object], ...]: ...

    def items(self, filters: Sequence[Filter]) -> tuple[tuple[str, int], ...]: ...

    def too_large(self, filters: Sequence[Filter]) -> tuple[tuple[int, str], ...]:
        """The kind and author of each event refused as too large that a filter
        may match and no newer held version replaces."""
        ...

    def marks(self, relay: str) -> Mapping[str, int]: ...

    def mark(self, relay: str, followed: Sequence[str], at: int) -> None: ...

    def close(self) -> None: ...


class Signer(Protocol):
    """Signs Nostr events with one key. The key: the caller's own, wherever
    their Signer keeps it; the library sees its public key alone."""

    @property
    def key(self) -> Key: ...

    def sign(self, unsigned: Mapping[str, object]) -> dict[str, object]: ...


class Wallet(Protocol):
    """Signs for one Bitcoin address: a BIP-322 message, for an address
    record, and a PSBT, signed and finalized."""

    @property
    def bitcoin_address(self) -> BitcoinAddress: ...

    def sign_message(self, message: bytes) -> str: ...

    def sign_psbt(self, psbt: bytes) -> bytes: ...


class BlobStore(Protocol):
    """Blossom servers (BUD-01, BUD-02): a file uploaded and deleted with an
    authorization the Signer signs, and downloaded by its hash."""

    def upload(
        self, data: bytes, servers: Sequence[str], signer: Signer, *, timeout: float
    ) -> tuple[Outcome, ...]: ...

    def download(
        self, file: FileHash, servers: Sequence[str], *, timeout: float
    ) -> bytes | None: ...

    def delete(
        self, file: FileHash, servers: Sequence[str], signer: Signer, *, timeout: float
    ) -> tuple[Outcome, ...]: ...
