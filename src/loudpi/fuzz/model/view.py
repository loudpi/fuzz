"""What one Fuzz client has seen: its view.

Every derived term of the Fuzz text is relative to what a Fuzz client has
seen, so every function in loudpi.fuzz.model.terms takes a View as its first
argument and nothing else from outside. A View holds only what was seen:
the signed events whose signatures hold, the transactions, and which of
them are confirmed on the best chain the client knows, or None when it
knows no best chain. It reads the chain of one Bitcoin network, and every
address record in it was read on that network. It holds nothing derived,
and two Views are never mixed.

view() builds one from signed events in any order; best_chain() reads which
transactions are confirmed from the blocks a client knows, or None.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from .chain import Block, Transaction
from .events import (
    AddressRecord,
    NostrSet,
    PatronProof,
    Publication,
    SignedEvent,
    Withdrawal,
)
from .values import BitcoinNetwork, BlockHash, RefusedError, Txid

# The prev of the first block: 64 zeros, the format's mark of it.
FIRST_PREV = BlockHash("0" * 64)


@dataclass(frozen=True)
class View:
    """The signed events, transactions and confirmed txids one Fuzz client
    has seen on the chain of one Bitcoin network."""

    chain: BitcoinNetwork
    address_records: tuple[AddressRecord, ...]
    publications: tuple[Publication, ...]
    withdrawals: tuple[Withdrawal, ...]
    patron_proofs: tuple[PatronProof, ...]
    sets: tuple[NostrSet, ...]
    transactions: tuple[Transaction, ...]
    # The txids in a block on the best chain the client knows; None when it
    # knows no best chain, and each term that reads it raises WrongTipError.
    confirmed: frozenset[Txid] | None


def view(
    chain: BitcoinNetwork,
    events: Iterable[SignedEvent],
    transactions: Iterable[Transaction],
    confirmed: Iterable[Txid] | None,
) -> View:
    """The View on chain of these signed events, transactions and confirmed
    txids (None for no best chain), or RefusedError for an address record
    read on another chain. A transaction given twice is held once."""
    seen = tuple(events)
    for found in seen:
        if isinstance(found, AddressRecord) and found.chain != chain:
            raise RefusedError(f"address record {found.id} was read on {found.chain}, not {chain}")
    return View(
        chain=chain,
        address_records=tuple(e for e in seen if isinstance(e, AddressRecord)),
        publications=tuple(e for e in seen if isinstance(e, Publication)),
        withdrawals=tuple(e for e in seen if isinstance(e, Withdrawal)),
        patron_proofs=tuple(e for e in seen if isinstance(e, PatronProof)),
        sets=tuple(e for e in seen if isinstance(e, NostrSet)),
        transactions=tuple({tx.txid: tx for tx in transactions}.values()),
        confirmed=None if confirmed is None else frozenset(confirmed),
    )


def best_chain(tip: BlockHash, blocks: Iterable[Block]) -> frozenset[Txid] | None:
    """The txids confirmed on the best chain: those in each block on the walk
    from the chain tip by prev, when it reaches the first block, whose prev
    is 64 zeros. None when a block on the walk, the tip included, is missing
    or the walk loops, since the chain up to the tip cannot be read (Fuzz
    Terms, Best chain and confirmed). A block off the walk adds nothing."""
    known = {block.hash: block for block in blocks}
    found: set[Txid] = set()
    seen: set[BlockHash] = set()
    at = tip
    while at in known and at not in seen:
        seen.add(at)
        found.update(known[at].txids)
        if known[at].prev == FIRST_PREV:
            return frozenset(found)
        at = known[at].prev
    return None
