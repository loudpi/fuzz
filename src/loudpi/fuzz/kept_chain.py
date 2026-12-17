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
  so a read while the server is down reports it missed, unless the tip is
  a file's (below). polled is the time of the last tip read, read of the
  last one that succeeded.
- genesis is read once. tip, history at the kept tip, in_best_chain of a
  kept block, transaction of a kept txid and header of a kept block answer
  from what it keeps; anything else, head and broadcast go to the chain
  server. Once closed, every call but genesis goes to the chain server.
- lag gives the kept tip, the seconds past the time the next tip read was
  due, and each followed address whose history is not kept, not complete
  or not at the kept tip.
- Given a file, a ChainStore, it reads the header of each block of what it
  keeps once, a read that failed again at the next update, and answers
  header of a kept block from it. After each update it keeps in the file
  the genesis, the tip, the histories at the tip, the transactions, each
  of their blocks with its height, header, time and whether it is on the
  best chain, and the time of day of the last tip read and of the last
  whole read. A fresh start on the file answers from what it holds at once:
  the file's tip stands until a tip read succeeds, even after one that
  failed, and lag's behind counts from the time of day it was read. The
  first update then catches up as any other: a head from each history
  kept, the blocks of the newest heights asked again at a new tip, and the
  whole read a DAY after the last one. Without a file it reads no header.
"""

import logging
import math
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from .client import left
from .model.values import BitcoinAddress, BlockHash, FuzzError, Txid
from .ports import ChainKept, ChainSource, ChainStore, ChainTx, Head, History, KeptBlock, kept_up

logger = logging.getLogger(__name__)

# Seconds between the whole reads of everything kept.
DAY = 86400.0
# The newest heights whose blocks are asked again at a new tip.
HEIGHTS = 6

_EMPTY = History((), True)


@dataclass(frozen=True, slots=True)
class _Kept:
    """What the updates read: the tip, each history with the tip it was
    read at, each transaction, whether each block is on the best chain of
    the tip, and each block's header."""

    tip: BlockHash | None = None
    histories: Mapping[BitcoinAddress, tuple[BlockHash, History]] = field(default_factory=dict)
    transactions: Mapping[Txid, ChainTx] = field(default_factory=dict)
    best: Mapping[BlockHash, bool] = field(default_factory=dict)
    headers: Mapping[BlockHash, bytes] = field(default_factory=dict)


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


def _time(header: bytes) -> int:
    """The time an 80 byte block header holds."""
    return int.from_bytes(header[68:72], "little")


def _kept_blocks(held: _Kept, histories: Iterable[History]) -> dict[BlockHash, KeptBlock]:
    """Each block of histories and of held's transactions, as a file keeps
    it: its time the header's once read, else a transaction's."""
    txs = [*(tx for history in histories for tx in history.transactions)]
    txs += held.transactions.values()
    times: dict[BlockHash, int] = {}
    for tx in txs:
        if tx.block is not None and tx.time is not None:
            times.setdefault(tx.block, tx.time)
    found = {}
    for block, height in _blocks((), txs).items():
        header = held.headers.get(block)
        at = times.get(block) if header is None else _time(header)
        found[block] = KeptBlock(height, header, at, held.best.get(block))
    return found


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
        file: ChainStore | None = None,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.server = server
        self.every = every
        self.clock = clock
        self.file = file
        self.wall = wall
        self.lock = threading.Lock()
        # Held while what is kept is written to the file.
        self.writing = threading.Lock()
        self.held = _Kept()
        self.followed: tuple[BitcoinAddress, ...] = ()
        self.closed = False
        self.first: BlockHash | None = None
        self.polled = self.read = float("-inf")
        self.day = clock()
        # The times of day of read and day, as the file keeps them.
        self.read_at: float | None = None
        self.day_at = wall()
        # Whether the tip is the file's, read in an earlier run, and no tip
        # read has succeeded since.
        self.restored = False
        self.written: ChainKept | None = None
        self.turn = 0
        # What failed or was not given since the tip was last read.
        self.misses: set[Txid] = set()
        self.failed: set[BitcoinAddress] = set()
        # What is kept but to be read again until a read succeeds.
        self.whole: set[BitcoinAddress] = set()
        self.again: set[Txid] = set()
        self.asks: set[BlockHash] = set()
        if file is not None:
            self._restore(file)

    def _restore(self, file: ChainStore) -> None:
        """Hold what the file kept, its times of day on the monotonic clock."""
        try:
            kept = file.chain_kept()
        except FuzzError, OSError:
            logger.exception("kept.chain: what the file kept does not read")
            return
        if kept is None:
            return
        self.written = kept
        now, today = self.clock(), self.wall()
        self.first = kept.genesis
        self.day, self.day_at = now - max(0.0, today - kept.day), kept.day
        if kept.tip is None or kept.read is None:
            return
        self.read, self.read_at = now - max(0.0, today - kept.read), kept.read
        self.restored = True
        blocks = kept.blocks.items()
        self.held = _Kept(
            kept.tip,
            {address: (kept.tip, history) for address, history in kept.histories.items()},
            dict(kept.transactions),
            {block: found.best for block, found in blocks if found.best is not None},
            {block: found.header for block, found in blocks if found.header is not None},
        )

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
                self.read_at = self.wall()
                self.restored = False
            self.misses.clear()
            self.failed.clear()
            self.turn += 1
        if tip is None:
            return
        blocks = _blocks((h for _, h in histories.values()), transactions.values())
        if polled and now - self.day >= DAY:
            self.day, self.day_at = now, self.wall()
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
        headers = {block: found for block, found in was.headers.items() if block in blocks}
        if self.file is not None:
            self._headers(blocks, headers, until)
        with self.lock:
            if self.closed:
                return
            self.held = _Kept(tip, histories, transactions, best, headers)
        self._write()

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

    def _headers(
        self, blocks: Iterable[BlockHash], headers: dict[BlockHash, bytes], until: float
    ) -> None:
        """Read the header of each block not in headers; a failed read is
        tried again at the next update."""
        for block in blocks:
            if block not in headers:
                try:
                    headers[block] = self.server.header(block, left(until))
                except FuzzError, OSError:
                    continue

    def _write(self) -> None:
        """Keep in the file what is held, when it changed since last kept;
        a write that fails is logged, and what is held stays as it is."""
        if self.file is None:
            return
        with self.writing:
            with self.lock:
                if self.closed:
                    return
                held, first, read, day = self.held, self.first, self.read_at, self.day_at
            at = {a: h for a, (tip, h) in held.histories.items() if tip == held.tip}
            blocks = _kept_blocks(held, at.values())
            kept = ChainKept(first, held.tip, read, day, at, held.transactions, blocks)
            if kept == self.written:
                return
            try:
                self.file.keep_chain(kept)
            except FuzzError, OSError:
                logger.exception("kept.chain: the file did not keep what was read")
                return
            self.written = kept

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

    def kept_header(self, block: BlockHash) -> bytes | None:
        """The header kept of block."""
        with self.lock:
            return self.held.headers.get(block)

    def genesis(self, timeout: float) -> BlockHash:
        with self.lock:
            first = self.first
        if first is None:
            first = self.server.genesis(timeout)
            with self.lock:
                self.first = first
            self._write()
        return first

    def tip(self, timeout: float) -> BlockHash:
        with self.lock:
            tip = self.held.tip if self.read >= self.polled or self.restored else None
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
        found = self.kept_header(block)
        return self.server.header(block, timeout) if found is None else found

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        return self.server.broadcast(raw, timeout, live=live)
