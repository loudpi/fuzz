"""The ports: the shapes an adapter fills, so any kind of server can fill a
slot of fuzz.Client (everything the library plugs in is a slot).

- ChainSource, the chain server, and what it answers: ChainTx and History.
- Relays, the Nostr relays, asked with Filters, answering a RelayAnswer
  and an Outcome per relay sent to.
- Signer, which signs Nostr events with a key, and Wallet, which signs for
  a Bitcoin address: the only way the library signs anything. The caller passes
  one in per call; the library keeps none.

- BlobStore, the Blossom servers: upload, download and delete a file.

Each timeout is the seconds the call has left.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

from .model.chain import Transaction
from .model.values import BitcoinAddress, BlockHash, FileHash, Key, Txid


@dataclass(frozen=True, slots=True)
class ChainTx:
    """A transaction as the chain server gives it, with the output each input
    spends (the server is trusted for them), and the block that
    holds it, None while it is in the mempool."""

    transaction: Transaction
    block: BlockHash | None


@dataclass(frozen=True, slots=True)
class History:
    """The transactions that pay or spend a Bitcoin address, and whether the
    server gave them all before the timeout."""

    transactions: tuple[ChainTx, ...]
    complete: bool


class ChainSource(Protocol):
    """A chain server, trusted for transactions, spent outputs, the tip and
    the best chain; the library checks only its genesis."""

    def genesis(self, timeout: float) -> BlockHash: ...

    def tip(self, timeout: float) -> BlockHash: ...

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool: ...

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> History: ...

    def transaction(self, txid: Txid, timeout: float) -> ChainTx | None: ...

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        """Send a signed transaction; refuse mainnet unless live is True."""
        ...


@dataclass(frozen=True, slots=True)
class Filter:
    """A NIP-01 filter: kinds, authors, and tag values by tag letter."""

    kinds: tuple[int, ...]
    authors: tuple[Key, ...] = ()
    tags: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def as_json(self) -> dict[str, object]:
        """The filter as NIP-01's JSON writes it."""
        found: dict[str, object] = {"kinds": list(self.kinds)}
        if self.authors:
            found["authors"] = list(self.authors)
        for letter, values in self.tags:
            found["#" + letter] = list(values)
        return found


@dataclass(frozen=True, slots=True)
class RelayAnswer:
    """The events the relays sent, verified and matching a filter asked,
    each once, kind 5 included, nothing hidden; and the relays not read in
    time."""

    events: tuple[Mapping[str, object], ...]
    missed: tuple[str, ...]


# What became of an event sent to one server: accepted; refused, with the
# server's reason; asked for NIP-42 authentication; out of time; or failed,
# the server not reached or refused by the host guard.
type OutcomeStatus = Literal["accepted", "refused", "auth", "timeout", "failed"]


@dataclass(frozen=True, slots=True)
class Outcome:
    """What became of one event at one server, a relay or a Blossom server."""

    server: str
    status: OutcomeStatus
    message: str


class Relays(Protocol):
    """Nostr relays: read with filters, from the relays named and the write
    relays (NIP-65) of the outbox keys; and sent to the relays named, never
    one an event names."""

    def query(
        self,
        filters: Sequence[Filter],
        relays: Sequence[str],
        *,
        outbox: Sequence[Key],
        timeout: float,
    ) -> RelayAnswer: ...

    def send(
        self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
    ) -> tuple[Outcome, ...]: ...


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
