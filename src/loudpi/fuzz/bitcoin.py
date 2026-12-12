"""Bitcoin as a chain server tells it, typed: transactions, where they are
confirmed, unspent outputs and address histories; and Chain, the interface
of the chain reads a Fuzz client makes.

This is the pure core's part of the chain. A client turns a server's answer
into these classes, loudpi.fuzz.esplora for Esplora's JSON, and no caller reads
the server's shape: a caller reads a Tx, never a key of Esplora's JSON. Every
Esplora server answers the same routes, so changing a provider is changing
a URL; a server of another kind, such as one's own node, is one more class
that keeps Chain.

Amounts are whole sats and scripts lowercase hex. A transaction in the
mempool has no Confirmation.

kept_up() brings a kept history up to date from the newest pages read, and
crosscheck() compares the confirmed outputs two servers sent for the same
addresses. Both are pure, as the rest of this module is.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Confirmation:
    """Where a transaction is confirmed: the block's height, its hash and its
    time, when the server names them."""

    height: int
    block_hash: str | None
    time: int | None


@dataclass(frozen=True, slots=True)
class TxOutput:
    """An output: the script it pays as hex, the Bitcoin address of that
    script when it has one, and its sats."""

    script: str
    address: str | None
    sats: int


@dataclass(frozen=True, slots=True)
class TxInput:
    """An input: the outpoint it spends, (txid, output index), None for a
    coinbase input; and the output it spends, when the server sent it."""

    outpoint: tuple[str, int] | None
    spent: TxOutput | None


@dataclass(frozen=True, slots=True)
class Tx:
    """One transaction: its txid, inputs and outputs in order, and where it
    is confirmed, None while it sits in the mempool."""

    txid: str
    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    confirmation: Confirmation | None

    @property
    def confirmed(self) -> bool:
        return self.confirmation is not None

    @property
    def height(self) -> int | None:
        """The height of the block that holds it, None in the mempool."""
        return None if self.confirmation is None else self.confirmation.height

    @property
    def time(self) -> int | None:
        """The time of the block that holds it, None in the mempool or unnamed."""
        return None if self.confirmation is None else self.confirmation.time

    @property
    def funding(self) -> tuple[tuple[str, int], ...]:
        """The outpoints it spends. A coinbase input spends none."""
        return tuple(i.outpoint for i in self.inputs if i.outpoint is not None)

    @property
    def funders(self) -> tuple[str, ...]:
        """The Bitcoin addresses of the outputs it spends, each once, in input order."""
        found: dict[str, None] = {}
        for tx_input in self.inputs:
            if tx_input.spent is not None and tx_input.spent.address:
                found.setdefault(tx_input.spent.address, None)
        return tuple(found)


@dataclass(frozen=True, slots=True)
class Unspent:
    """An unspent output of an address: its outpoint, its sats and where it
    is confirmed, None in the mempool."""

    txid: str
    vout: int
    sats: int
    confirmation: Confirmation | None

    @property
    def confirmed(self) -> bool:
        return self.confirmation is not None


@dataclass(frozen=True, slots=True)
class History:
    """The transactions of one address, mempool first, then confirmed newest first.

    mempool_complete is False when the server could not page past a full
    mempool answer, so newer ones may wait unseen. complete is about the
    confirmed history, which every confirmed sum reads, so it does not
    depend on the mempool.
    """

    address: str
    txs: tuple[Tx, ...]
    complete: bool
    mempool_complete: bool = True

    def holds(self, txid: str) -> bool:
        """True when the history holds the transaction txid."""
        return any(tx.txid == txid for tx in self.txs)


@dataclass(frozen=True, slots=True)
class Head:
    """The newest part of one address's history, read to bring a kept copy
    up to date (Chain.head, kept_up).

    mempool holds every mempool transaction, as History does. confirmed
    holds the chain pages read, newest first, up to the first full page
    that holds a transaction of the kept copy, or every page when whole is
    True, and then it is the whole confirmed history. complete is False
    when the budget ran out before the reads ended.
    """

    address: str
    mempool: tuple[Tx, ...]
    confirmed: tuple[Tx, ...]
    whole: bool
    complete: bool = True
    mempool_complete: bool = True


class Chain(Protocol):
    """The chain reads a Fuzz client makes, from one server for one task.

    base_url names the server, and tip is the tip height this client read
    last, None before it read one. Each read raises its client's error when
    the server fails or refuses.
    """

    @property
    def base_url(self) -> str: ...

    @property
    def tip(self) -> int | None: ...

    def network(self) -> str:
        """main, test, testnet4, signet or regtest."""
        ...

    def tip_height(self) -> int:
        """The height of the newest block."""
        ...

    def block_hash(self, height: int) -> str:
        """The hash of the block at height."""
        ...

    def block_header(self, block_hash: str) -> str:
        """The 80 byte header of a block, as 160 hex digits."""
        ...

    def tx(self, txid: str) -> Tx | None:
        """One transaction, confirmed or in the mempool, or None when unknown."""
        ...

    def tx_hex(self, txid: str) -> str:
        """One transaction as raw hex."""
        ...

    def utxos(self, address: str) -> list[Unspent]:
        """The unspent outputs of an address."""
        ...

    def fee_estimates(self) -> dict[int, float]:
        """Confirmation target in blocks to fee rate in sat/vB."""
        ...

    def history(self, address: str, seen: str | None = None) -> History:
        """Every transaction of an address, read again when a kept copy lacks seen."""
        ...

    def head(self, address: str, kept: History | None) -> Head:
        """The newest part of an address's history, to bring kept up to date."""
        ...


def dedupe(txs: Iterable[Tx]) -> list[Tx]:
    """One copy per txid, in first-seen order. A confirmed copy replaces an unconfirmed one."""
    kept: dict[str, Tx] = {}
    for tx in txs:
        seen = kept.get(tx.txid)
        if seen is None or (not seen.confirmed and tx.confirmed):
            kept[tx.txid] = tx
    return list(kept.values())


def kept_up(kept: History, head: Head) -> History:
    """kept, brought up to date by head, the newest pages read since.

    The chain pages of head stand for every height they cover. Below the
    oldest transaction head holds, the floor, kept's confirmed transactions
    stay; above it only head's count, so one a reorg took off the best
    chain is gone; at the floor, kept's stay when the same block holds
    them, since a page may end inside a block. A whole head replaces every
    confirmed transaction. The mempool is head's. A reorg that reaches
    below the floor is not seen until the history is read whole again.
    """
    fresh = list(head.confirmed)
    older: list[Tx] = []
    floor = fresh[-1].confirmation if fresh and not head.whole else None
    if floor is not None:
        held = {tx.txid for tx in fresh}
        for tx in kept.txs:
            at = tx.confirmation
            if at is None or tx.txid in held:
                continue
            if at.height < floor.height or (
                at.height == floor.height and at.block_hash == floor.block_hash
            ):
                older.append(tx)
    return History(
        head.address,
        tuple(dedupe([*head.mempool, *fresh, *older])),
        head.complete and kept.complete,
        head.mempool_complete,
    )


@dataclass(frozen=True, slots=True)
class Crosscheck:
    """How a second server's confirmed outputs compare with the first's.

    host is the second server. compared counts the confirmed transactions
    either sent at or below height, the lower of the two tips. differing
    names, sorted, each txid one server holds confirmed there and the other
    does not, or holds with other outputs or in another block.
    """

    host: str
    height: int
    compared: int
    differing: tuple[str, ...]


Placed = tuple[int, str | None, tuple[tuple[str, int], ...]]


def confirmed_outputs(txs: Iterable[Tx], height: int) -> dict[str, Placed]:
    """txid to its block and outputs, for each transaction confirmed at or below height."""
    found: dict[str, Placed] = {}
    for tx in txs:
        at = tx.confirmation
        if at is not None and at.height <= height:
            outputs = tuple((out.script, out.sats) for out in tx.outputs)
            found[tx.txid] = (at.height, at.block_hash, outputs)
    return found


def crosscheck(
    host: str, first: Iterable[History], second: Iterable[History], height: int
) -> Crosscheck:
    """Compare the confirmed outputs of two servers' histories of the same addresses.

    A transaction above height, the lower tip, is left out, so a server one
    block behind the other differs on nothing it could not have seen.
    """
    mine = confirmed_outputs((tx for history in first for tx in history.txs), height)
    theirs = confirmed_outputs((tx for history in second for tx in history.txs), height)
    txids = mine.keys() | theirs.keys()
    differing = sorted(txid for txid in txids if mine.get(txid) != theirs.get(txid))
    return Crosscheck(host, height, len(txids), tuple(differing))
