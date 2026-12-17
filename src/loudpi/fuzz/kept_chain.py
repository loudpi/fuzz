"""kept.chain: the ChainSource of the kept mode. It reads the chain server
for the Bitcoin addresses and txids the kept mode follows and answers from
what it read, so a read of kept.client asks the chain server nothing for
them.

- Every chain_every seconds an update reads the tip, then the head of each
  followed address, and brings the address's history up with kept_up. The
  addresses are read in turn, each poll starting one further on. An
  address newly followed is read whole at once; a history not complete is
  read whole at the next poll. A history that still holds a block off the
  best chain after kept_up is read whole too, since kept_up cannot see a
  reorg below its floor; if that read fails, the history is dropped.
- Each followed txid is read once and kept. One in the mempool is read
  again at each new tip; one in a block off the best chain is dropped and
  read again at once; one the server did not give, or whose read failed,
  once the tip is read again.
- in_best_chain is kept for each block of what it keeps, for one tip. At a
  new tip the blocks of the newest HEIGHTS heights it keeps, and every
  block of no height, are asked again; a reorg HEIGHTS blocks deep or less
  changes no block below those. The rest stand until the daily read.
- Once a DAY, at a tip read, every history is read whole, every txid read
  again and every block asked again.
- An update's reads are answered from once all are done, so a read sees
  one tip and what was read at it. A head or transaction read that fails,
  or a head that runs out of time on a complete history, keeps what was
  read before and is tried again at the next tip read; a history kept so
  stays at the tip it was read at, so a read at the new tip asks the
  server. An in_best_chain ask that fails keeps what was asked before and
  is asked again at the next update. A transaction the server no longer
  gives is dropped.
- After a tip read that failed, tip asks the server until one succeeds,
  so a read while the server is down reports it missed. polled is the
  time of the last tip read, read of the last one that succeeded.
- genesis is read once. tip, history at the kept tip, in_best_chain of a
  kept block and transaction of a kept txid answer from what it keeps;
  anything else, head, header and broadcast go to the chain server. Once
  closed, every call but genesis goes to the chain server.
- lag gives the kept tip, the seconds past the time the next tip read was
  due, and each followed address whose history is not kept, not complete
  or not at the kept tip.
"""

import math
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


@dataclass(frozen=True, slots=True)
class ChainLag:
    """How far kept.chain is behind: tip, the tip it keeps, None before the
    first tip read; behind, the seconds past the time the next tip read was
    due, inf before the first, and while reads come on time up to a second
    plus the time of an update, since the kept mode checks once a second
    whether one is due; and addresses, each followed address whose history
    is not kept, not complete or not at that tip. A read of a history not
    kept or not at that tip asks the chain server; a read of one kept at
    that tip in part gets it with complete False."""

    tip: BlockHash | None
    behind: float
    addresses: tuple[BitcoinAddress, ...]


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
    """kept.chain over server, the chain server; every is the seconds between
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
        self.held = _Kept()
        self.followed: tuple[BitcoinAddress, ...] = ()
        self.closed = False
        self.first: BlockHash | None = None
        self.polled = self.read = float("-inf")
        self.day = clock()
        self.turn = 0
        # What failed or was not given since the tip was last read.
        self.misses: set[Txid] = set()
        self.failed: set[BitcoinAddress] = set()
        # What is kept but to be read again until a read succeeds.
        self.whole: set[BitcoinAddress] = set()
        self.again: set[Txid] = set()
        self.asks: set[BlockHash] = set()

    def due(self) -> bool:
        """Whether chain_every seconds passed since the last tip read."""
        with self.lock:
            polled = self.polled
        return self.clock() - polled >= self.every

    def update(
        self, addresses: Iterable[BitcoinAddress], txids: Iterable[Txid], until: float
    ) -> None:
        """Bring what is kept up for the addresses and txids followed, the
        rest dropped, reading the tip when due; until is the monotonic time
        the reads end by."""
        followed, wanted = list(dict.fromkeys(addresses)), list(dict.fromkeys(txids))
        with self.lock:
            if self.closed:
                return
            was, self.followed = self.held, tuple(followed)
        histories = {a: was.histories[a] for a in followed if a in was.histories}
        transactions = {t: was.transactions[t] for t in wanted if t in was.transactions}
        best = dict(was.best)
        self.whole &= set(followed)
        self.again &= set(wanted)
        tip, now = was.tip, self.clock()
        polled = now - self.polled >= self.every
        if polled:
            try:
                tip = self.server.tip(left(until))
            except FuzzError, OSError:
                with self.lock:
                    self.polled = now
                return
            with self.lock:
                self.polled = self.read = now
            self.misses.clear()
            self.failed.clear()
            self.turn += 1
        if tip is None:
            return
        blocks = _blocks((h for _, h in histories.values()), transactions.values())
        if polled and now - self.day >= DAY:
            self.day = now
            self.whole.update(followed)
            self.again.update(wanted)
            self.asks.update(blocks)
        if tip != was.tip and was.tip is not None:
            heights = sorted({h for h in blocks.values() if h is not None}, reverse=True)
            newest = set(heights[:HEIGHTS])
            self.asks.update(b for b, h in blocks.items() if h is None or h in newest)
            self.again.update(t for t, tx in transactions.items() if tx.block is None)
        self._ask(blocks, best, until)
        off = {block for block, on in best.items() if not on}
        turn = self.turn % len(followed) if followed else 0
        for address in (*followed[turn:], *followed[:turn]):
            self._history(address, tip, polled, histories, off, until)
        transactions = {t: tx for t, tx in transactions.items() if tx.block not in off}
        for txid in wanted:
            if txid in self.misses or (txid in transactions and txid not in self.again):
                continue
            self._transaction(txid, transactions, until)
        blocks = _blocks((h for _, h in histories.values()), transactions.values())
        best = {block: on for block, on in best.items() if block in blocks}
        self.asks &= blocks.keys()
        self._ask(blocks, best, until)
        with self.lock:
            if not self.closed:
                self.held = _Kept(tip, histories, transactions, best)

    def _history(
        self,
        address: BitcoinAddress,
        tip: BlockHash,
        polled: bool,
        histories: dict[BitcoinAddress, tuple[BlockHash, History]],
        off: set[BlockHash],
        until: float,
    ) -> None:
        """Bring address's history up to tip: from a head when it is kept
        complete, whole when it is not or is due a whole read, and whole
        again when it still holds a block off the best chain. A history kept
        stays when the read fails, or when its head runs out of time."""
        old = histories.get(address)
        if address in self.failed or (old is not None and not polled):
            return
        kept = None if old is None or not old[1].complete else old[1]
        base = None if address in self.whole else kept
        found = self._head(address, base, kept is not None, until)
        if found is not None and base is not None and _off(found, off):
            found = self._head(address, None, True, until)
            if found is None:
                histories.pop(address, None)
        if found is None:
            self.failed.add(address)
        else:
            histories[address] = (tip, found)
            self.whole.discard(address)

    def _head(
        self, address: BitcoinAddress, base: History | None, keep: bool, until: float
    ) -> History | None:
        """base brought up by a head read, or the whole history when base is
        None; None when the read failed, or when keep and it ran out of
        time."""
        try:
            head: Head = self.server.head(address, base, left(until))
        except FuzzError, OSError:
            return None
        if keep and not head.complete:
            return None
        return kept_up(_EMPTY if base is None else base, head)

    def _transaction(self, txid: Txid, transactions: dict[Txid, ChainTx], until: float) -> None:
        """Read txid: kept when given, dropped when the server gives none,
        and kept as it was when the read fails."""
        try:
            found = self.server.transaction(txid, left(until))
        except FuzzError, OSError:
            self.misses.add(txid)
            return
        self.again.discard(txid)
        if found is None:
            self.misses.add(txid)
            transactions.pop(txid, None)
        else:
            transactions[txid] = found

    def _ask(
        self, blocks: Mapping[BlockHash, int | None], best: dict[BlockHash, bool], until: float
    ) -> None:
        """Ask in_best_chain of each block not in best or to be asked again;
        a failed ask keeps what was asked before and is asked again at the
        next update."""
        for block in blocks:
            if block not in best or block in self.asks:
                try:
                    best[block] = self.server.in_best_chain(block, left(until))
                except FuzzError, OSError:
                    continue
                self.asks.discard(block)

    def close(self) -> None:
        """Keep nothing more; every call but genesis goes to the server."""
        with self.lock:
            self.closed = True
            self.held = _Kept()

    def lag(self) -> ChainLag:
        """How far it is behind; once closed, nothing, since every read
        asks the chain server."""
        with self.lock:
            if self.closed:
                return ChainLag(None, 0.0, ())
            held, read, followed = self.held, self.read, self.followed
        behind = max(0.0, self.clock() - read - self.every) if read > -math.inf else math.inf
        stale = []
        for address in followed:
            found = held.histories.get(address)
            if found is None or found[0] != held.tip or not found[1].complete:
                stale.append(address)
        return ChainLag(held.tip, behind, tuple(stale))

    def kept_history(self, address: BitcoinAddress) -> History | None:
        """The history kept of address, at whichever tip it was read."""
        with self.lock:
            found = self.held.histories.get(address)
        return None if found is None else found[1]

    def kept_transaction(self, txid: Txid) -> ChainTx | None:
        """The transaction kept of txid."""
        with self.lock:
            return self.held.transactions.get(txid)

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
            tip = self.held.tip if self.read >= self.polled else None
        return self.server.tip(timeout) if tip is None else tip

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool:
        with self.lock:
            found = self.held.best.get(block)
        return self.server.in_best_chain(block, timeout) if found is None else found

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> History:
        with self.lock:
            found = self.held.histories.get(address)
        if found is not None and found[0] == tip:
            return found[1]
        return self.server.history(address, tip, timeout)

    def head(self, address: BitcoinAddress, kept: History | None, timeout: float) -> Head:
        return self.server.head(address, kept, timeout)

    def transaction(self, txid: Txid, timeout: float) -> ChainTx | None:
        found = self.kept_transaction(txid)
        return self.server.transaction(txid, timeout) if found is None else found

    def header(self, block: BlockHash, timeout: float) -> bytes:
        return self.server.header(block, timeout)

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        return self.server.broadcast(raw, timeout, live=live)
