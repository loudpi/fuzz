"""kept.chain: the ChainSource of the kept mode. It reads the chain server
for the Bitcoin addresses and txids the kept mode follows and answers from
what it read, so a read of kept.client asks the chain server nothing for
them.

- Every chain_every seconds an update reads the tip, then the head of each
  followed address, and brings the address's history up with kept_up. An
  address newly followed, or whose history is not complete, is read whole
  at once. A history that still holds a block off the best chain after
  kept_up is read whole too, since kept_up cannot see a reorg below its
  floor.
- Each followed txid is read once and kept. One in the mempool is read
  again at each new tip; one the server did not give, or whose read
  failed, once the tip is read again; one in a block off the best chain at
  once.
- in_best_chain is kept for each block of what it keeps, for one tip. At a
  new tip the blocks of the newest HEIGHTS heights it keeps, and every
  block of no height, are asked again; a reorg HEIGHTS blocks deep or less
  changes no block below those. The rest stand until the daily read.
- Once a DAY every history is read whole, every txid read again and every
  block asked again.
- An update's reads are answered from once all are done, so a read sees
  one tip and what was read at it. A tip read that fails leaves all as it
  was; a head read that fails leaves the history at the tip it was read
  at, so a read at the new tip asks the server.
- genesis is read once. tip, history at the kept tip, in_best_chain of a
  kept block and transaction of a kept txid answer from what it keeps;
  anything else, head and broadcast go to the chain server. Once closed,
  every call but genesis goes to the chain server.
"""

import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from .client import left
from .model.values import BitcoinAddress, BlockHash, FuzzError, Txid
from .ports import ChainSource, ChainTx, Head, History, kept_up

# Seconds between the whole reads of everything kept.
DAY = 86400.0
# The newest heights whose blocks are asked again at a new tip.
HEIGHTS = 6

_EMPTY = History((), True)


@dataclass(frozen=True, slots=True)
class _Kept:
    """What the updates read: the tip, each history with the tip it was
    read at, each transaction, and whether each block is on the best chain
    of the tip."""

    tip: BlockHash | None = None
    histories: Mapping[BitcoinAddress, tuple[BlockHash, History]] = field(default_factory=dict)
    transactions: Mapping[Txid, ChainTx] = field(default_factory=dict)
    best: Mapping[BlockHash, bool] = field(default_factory=dict)


def _blocks(histories: Iterable[History], txs: Iterable[ChainTx]) -> dict[BlockHash, int | None]:
    """The block of each transaction, with its height."""
    found: dict[BlockHash, int | None] = {}
    for tx in (*(tx for history in histories for tx in history.transactions), *txs):
        if tx.block is not None and found.get(tx.block) is None:
            found[tx.block] = tx.height
    return found


def _off(history: History, off: set[BlockHash]) -> bool:
    return any(tx.block in off for tx in history.transactions)


class KeptChain:
    """kept.chain, on the chain server server; every is the seconds between
    tip reads, clock the monotonic clock. update runs on one thread at a
    time; every other method may be called from any thread."""

    def __init__(
        self,
        server: ChainSource,
        every: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.server = server
        self.every = every
        self.clock = clock
        self.lock = threading.Lock()
        self.kept = _Kept()
        self.closed = False
        self.first: BlockHash | None = None
        self.polled = float("-inf")
        self.day = clock()
        # The txids not given since the tip was last read.
        self.misses: set[Txid] = set()

    def due(self) -> bool:
        """Whether chain_every seconds passed since the last tip read."""
        return self.clock() - self.polled >= self.every

    def update(
        self, addresses: Iterable[BitcoinAddress], txids: Iterable[Txid], until: float
    ) -> None:
        """Bring what is kept up for the addresses and txids followed, the
        rest dropped, reading the tip when due; until is the monotonic time
        the reads end by."""
        with self.lock:
            if self.closed:
                return
            was = self.kept
        followed, wanted = list(dict.fromkeys(addresses)), list(dict.fromkeys(txids))
        histories = {a: was.histories[a] for a in followed if a in was.histories}
        transactions = {t: was.transactions[t] for t in wanted if t in was.transactions}
        best = dict(was.best)
        tip, now = was.tip, self.clock()
        polled = tip is None or now - self.polled >= self.every
        if polled:
            self.polled = now
            try:
                tip = self.server.tip(left(until))
            except FuzzError, OSError:
                return
            self.misses.clear()
        if tip is None:
            return
        if now - self.day >= DAY:
            self.day = now
            histories, transactions, best = {}, {}, {}
        if tip != was.tip and was.tip is not None:
            blocks = _blocks((h for _, h in histories.values()), transactions.values())
            heights = sorted({h for h in blocks.values() if h is not None}, reverse=True)
            newest = set(heights[:HEIGHTS])
            for block, height in blocks.items():
                if height is None or height in newest:
                    best.pop(block, None)
            self._ask(blocks, best, until)
            transactions = {t: tx for t, tx in transactions.items() if tx.block is not None}
        off = {block for block, on in best.items() if not on}
        for address in followed:
            self._history(address, tip, polled, histories, off, until)
        transactions = {t: tx for t, tx in transactions.items() if tx.block not in off}
        for txid in wanted:
            if txid not in transactions and txid not in self.misses:
                self._transaction(txid, transactions, until)
        blocks = _blocks((h for _, h in histories.values()), transactions.values())
        best = {block: on for block, on in best.items() if block in blocks}
        self._ask(blocks, best, until)
        with self.lock:
            if not self.closed:
                self.kept = _Kept(tip, histories, transactions, best)

    def _history(
        self,
        address: BitcoinAddress,
        tip: BlockHash,
        polled: bool,
        histories: dict[BitcoinAddress, tuple[BlockHash, History]],
        off: set[BlockHash],
        until: float,
    ) -> None:
        """Bring address's history up to tip: from a head when it is kept,
        whole when it is not, and whole again when it still holds a block
        off the best chain."""
        old = histories.get(address)
        if old is not None and old[0] == tip and not polled:
            return
        base = None if old is None or not old[1].complete else old[1]
        found = self._head(address, base, until)
        if found is not None and base is not None and _off(found, off):
            found = self._head(address, None, until)
            if found is None:
                histories.pop(address, None)
        if found is not None:
            histories[address] = (tip, found)

    def _head(self, address: BitcoinAddress, base: History | None, until: float) -> History | None:
        """base brought up by a head read, or None when the read failed."""
        try:
            head: Head = self.server.head(address, base, left(until))
        except FuzzError, OSError:
            return None
        return kept_up(_EMPTY if base is None else base, head)

    def _transaction(self, txid: Txid, transactions: dict[Txid, ChainTx], until: float) -> None:
        try:
            found = self.server.transaction(txid, left(until))
        except FuzzError, OSError:
            found = None
        if found is None:
            self.misses.add(txid)
        else:
            transactions[txid] = found

    def _ask(
        self, blocks: Mapping[BlockHash, int | None], best: dict[BlockHash, bool], until: float
    ) -> None:
        """Ask in_best_chain of each block not in best; a failed ask is
        asked again at the next update."""
        for block in blocks:
            if block not in best:
                try:
                    best[block] = self.server.in_best_chain(block, left(until))
                except FuzzError, OSError:
                    continue

    def close(self) -> None:
        """Keep nothing more; every call but genesis goes to the server."""
        with self.lock:
            self.closed = True
            self.kept = _Kept()

    def kept_history(self, address: BitcoinAddress) -> History | None:
        """The history kept of address, at whichever tip it was read."""
        with self.lock:
            found = self.kept.histories.get(address)
        return None if found is None else found[1]

    def kept_transaction(self, txid: Txid) -> ChainTx | None:
        """The transaction kept of txid."""
        with self.lock:
            return self.kept.transactions.get(txid)

    def genesis(self, timeout: float) -> BlockHash:
        with self.lock:
            first = self.first
        if first is None:
            first = self.server.genesis(timeout)
            with self.lock:
                self.first = first
        return first

    def tip(self, timeout: float) -> BlockHash:
        with self.lock:
            tip = self.kept.tip
        return self.server.tip(timeout) if tip is None else tip

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool:
        with self.lock:
            found = self.kept.best.get(block)
        return self.server.in_best_chain(block, timeout) if found is None else found

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> History:
        with self.lock:
            found = self.kept.histories.get(address)
        if found is not None and found[0] == tip:
            return found[1]
        return self.server.history(address, tip, timeout)

    def head(self, address: BitcoinAddress, kept: History | None, timeout: float) -> Head:
        return self.server.head(address, kept, timeout)

    def transaction(self, txid: Txid, timeout: float) -> ChainTx | None:
        found = self.kept_transaction(txid)
        return self.server.transaction(txid, timeout) if found is None else found

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        return self.server.broadcast(raw, timeout, live=live)
