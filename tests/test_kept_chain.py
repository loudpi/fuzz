"""kept.chain against a fake chain server and a fake clock: what it keeps
answered with no call, the rest passed to the server, the tip and each
head every poll, a reorg above the floor, the blocks of the newest six
heights asked again at a new tip, a history with a block off the best
chain read whole, the daily whole read, kept transactions, failures,
close and the lag report; and on a FileStore, each kept block's header,
read after the update's reads are answered from and at most HEADERS at a
time, and a fresh start that answers from the file, reads the server's
genesis before its first tip, lets the file's tip stand up to STALE
seconds, asks again what was still to be asked, and then catches up."""

import hashlib
import math
import sqlite3
import tempfile
import time
import unittest
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from unittest import mock

from loudpi.fuzz.file import FileStore
from loudpi.fuzz.kept_chain import DAY, HEADERS, STALE, ChainLag, KeptChain
from loudpi.fuzz.model.chain import Transaction
from loudpi.fuzz.model.values import BitcoinAddress, BlockHash, FuzzError, Sats, Txid
from loudpi.fuzz.network import GENESIS
from loudpi.fuzz.ports import ChainKept, ChainTx, Head, History
from loudpi.fuzz.wire import Output

EVERY = 30.0
# The time of the block at height 0, and of each one above it a second later.
TIME = 1_700_000_000

type Call = tuple[str, object]


def address(n: int) -> BitcoinAddress:
    return BitcoinAddress(b"\x00\x14" + hashlib.sha256(f"address {n}".encode()).digest()[:20])


def block(n: int, salt: str = "") -> BlockHash:
    return BlockHash(hashlib.sha256(f"block {n}{salt}".encode()).hexdigest())


def txid(n: int) -> Txid:
    return Txid(hashlib.sha256(f"tx {n}".encode()).hexdigest())


def tx(n: int, height: int | None = None, salt: str = "") -> ChainTx:
    """Transaction n, paying address n and spending from address n + 1, in
    the block at height, at its time, or in the mempool."""
    paid, spent = Output(address(n), Sats(1000 + n)), Output(address(n + 1), Sats(2000))
    found = Transaction(txid(n), (paid,), (spent,))
    if height is None:
        return ChainTx(found, None)
    return ChainTx(found, block(height, salt), height, TIME + height)


def header(b: BlockHash, at: int) -> bytes:
    """An 80 byte header of block b at time at. It does not hash to b: the
    server is trusted for it."""
    stamp = at.to_bytes(4, "little")
    return hashlib.sha256(b.encode()).digest() * 2 + b"\x00" * 4 + stamp + b"\x00" * 8


def ids(history: History) -> list[tuple[Txid, BlockHash | None]]:
    return [(found.transaction.txid, found.block) for found in history.transactions]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Server:
    """A chain server: each address's confirmed transactions newest first
    and its mempool, the transactions by txid, the blocks on the best chain
    and the tip, and its genesis. It notes each call, and with down fails
    each one."""

    def __init__(self) -> None:
        self.first = GENESIS["regtest"]
        self.at = block(0, "tip")
        self.confirmed: dict[BitcoinAddress, list[ChainTx]] = {}
        self.mempool: dict[BitcoinAddress, list[ChainTx]] = {}
        self.txs: dict[Txid, ChainTx] = {}
        self.best: set[BlockHash] = set()
        self.calls: list[Call] = []
        self.down = False

    def note(self, name: str, asked: object = None) -> None:
        self.calls.append((name, asked))
        if self.down:
            raise FuzzError("down")

    def place(self, a: BitcoinAddress, *found: ChainTx) -> None:
        """The address's history: found, mempool first, then newest first."""
        self.mempool[a] = [f for f in found if f.block is None]
        self.confirmed[a] = [f for f in found if f.block is not None]
        self.best.update(f.block for f in found if f.block is not None)
        self.txs.update((f.transaction.txid, f) for f in found)

    def genesis(self, timeout: float) -> BlockHash:
        self.note("genesis")
        return self.first

    def tip(self, timeout: float) -> BlockHash:
        self.note("tip")
        return self.at

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool:
        self.note("in_best_chain", block)
        return block in self.best

    def history(self, a: BitcoinAddress, tip: BlockHash, timeout: float) -> History:
        self.note("history", a)
        return History((*self.mempool.get(a, ()), *self.confirmed.get(a, ())), True)

    def head(self, a: BitcoinAddress, kept: History | None, timeout: float) -> Head:
        self.note("head", (a, kept is None))
        known = {f.transaction.txid for f in (kept.transactions if kept else ()) if f.block}
        read: list[ChainTx] = []
        for found in self.confirmed.get(a, ()):
            read.append(found)
            if found.transaction.txid in known:
                return Head(tuple(self.mempool.get(a, ())), tuple(read), False, True)
        return Head(tuple(self.mempool.get(a, ())), tuple(read), True, True)

    def transaction(self, asked: Txid, timeout: float) -> ChainTx | None:
        self.note("transaction", asked)
        return self.txs.get(asked)

    def header(self, asked: BlockHash, timeout: float) -> bytes:
        """The header of a block of a transaction it holds, at that
        transaction's time."""
        self.note("header", asked)
        at = next((f.time for f in self.txs.values() if f.block == asked and f.time), TIME)
        return header(asked, at)

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        self.note("broadcast")
        return txid(99)


class Rig:
    """kept.chain on a fake server and a fake clock, and on a FileStore at
    file when one is given. wall is the clock of the time of day, genesis
    the one of the program's chain."""

    def __init__(
        self,
        file: Path | None = None,
        server: Server | None = None,
        wall: Clock | None = None,
        genesis: BlockHash = GENESIS["regtest"],
    ) -> None:
        self.server = Server() if server is None else server
        self.clock = Clock()
        self.wall = Clock() if wall is None else wall
        if wall is None:
            self.wall.now = 1_800_000_000.0
        self.file = file
        self.store = None if file is None else FileStore(file)
        self.chain = KeptChain(
            self.server,
            EVERY,
            clock=self.clock,
            file=self.store,
            wall=self.wall,
            genesis=genesis,
        )

    def restart(self, seconds: float = 100.0, genesis: BlockHash = GENESIS["regtest"]) -> Rig:
        """kept.chain closed, and a fresh one on the same file and server,
        seconds later; the server's calls cleared."""
        assert self.store is not None
        self.chain.close()
        self.store.close()
        self.wall.now += seconds
        again = Rig(self.file, self.server, self.wall, genesis)
        self.server.calls.clear()
        return again

    def close(self) -> None:
        if self.store is not None:
            self.store.close()

    def update(self, addresses: Sequence[BitcoinAddress], txids: Sequence[Txid] = ()) -> list[Call]:
        """One update; the calls it made."""
        self.server.calls.clear()
        self.chain.update(addresses, txids, time.monotonic() + 5.0)
        found = list(self.server.calls)
        self.server.calls.clear()
        return found

    def poll(self, addresses: Sequence[BitcoinAddress], txids: Sequence[Txid] = ()) -> list[Call]:
        """chain_every seconds on, one update; the calls it made."""
        self.clock.now += EVERY
        return self.update(addresses, txids)


class Answers(unittest.TestCase):
    def test_a_read_of_what_it_keeps_asks_the_server_nothing(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(2), tx(1, 10))
        proof = tx(3, 11)
        rig.server.txs[proof.transaction.txid] = proof
        rig.server.best.add(block(11))
        rig.update([a], [proof.transaction.txid])
        chain = rig.chain
        for _ in range(2):
            self.assertEqual(chain.genesis(1.0), GENESIS["regtest"])
        tip = chain.tip(1.0)
        self.assertEqual(tip, rig.server.at)
        self.assertEqual(ids(chain.history(a, tip, 1.0)), [(txid(2), None), (txid(1), block(10))])
        self.assertTrue(chain.history(a, tip, 1.0).complete)
        self.assertTrue(chain.in_best_chain(block(10), 1.0))
        self.assertTrue(chain.in_best_chain(block(11), 1.0))
        self.assertEqual(chain.transaction(proof.transaction.txid, 1.0), proof)
        self.assertEqual(rig.server.calls, [("genesis", None)])

    def test_anything_else_goes_to_the_server(self) -> None:
        rig = Rig()
        a, b = address(1), address(2)
        rig.server.place(a, tx(1, 10))
        rig.update([a])
        chain = rig.chain
        chain.history(b, chain.tip(1.0), 1.0)
        chain.history(a, block(5, "other"), 1.0)
        chain.in_best_chain(block(20), 1.0)
        chain.transaction(txid(9), 1.0)
        chain.head(a, None, 1.0)
        chain.header(block(10), 1.0)
        chain.broadcast(b"raw", 1.0)
        self.assertEqual(
            [name for name, _ in rig.server.calls],
            ["history", "history", "in_best_chain", "transaction", "head", "header", "broadcast"],
        )

    def test_once_closed_every_call_goes_to_the_server(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a], [txid(1)])
        rig.chain.close()
        tip = rig.chain.tip(1.0)
        rig.chain.history(a, tip, 1.0)
        rig.chain.in_best_chain(block(10), 1.0)
        rig.chain.transaction(txid(1), 1.0)
        self.assertEqual(
            [name for name, _ in rig.server.calls],
            ["tip", "history", "in_best_chain", "transaction"],
        )
        self.assertEqual(rig.update([a], [txid(1)]), [])

    def test_with_no_tip_read_yet_the_tip_is_read_live(self) -> None:
        rig = Rig()
        self.assertEqual(rig.chain.tip(1.0), rig.server.at)
        self.assertEqual(rig.server.calls, [("tip", None)])


class Polls(unittest.TestCase):
    def test_each_poll_reads_the_tip_then_a_head_from_the_kept_history(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        self.assertEqual(
            rig.update([a]), [("tip", None), ("head", (a, True)), ("in_best_chain", block(10))]
        )
        self.assertEqual(rig.update([a]), [])
        self.assertFalse(rig.chain.due())
        rig.clock.now += EVERY
        self.assertTrue(rig.chain.due())
        rig.server.place(a, tx(2), tx(1, 10))
        self.assertEqual(rig.update([a]), [("tip", None), ("head", (a, False))])
        tip = rig.chain.tip(1.0)
        self.assertEqual(
            ids(rig.chain.history(a, tip, 1.0)), [(txid(2), None), (txid(1), block(10))]
        )

    def test_an_address_followed_later_is_read_whole_before_the_next_poll(self) -> None:
        rig = Rig()
        a, b = address(1), address(2)
        rig.server.place(a, tx(1, 10))
        rig.server.place(b, tx(2, 11))
        rig.update([a])
        self.assertEqual(rig.update([a, b]), [("head", (b, True)), ("in_best_chain", block(11))])
        rig.update([b])
        tip = rig.chain.tip(1.0)
        rig.chain.history(a, tip, 1.0)
        self.assertEqual(rig.server.calls, [("history", a)])

    def test_a_reorg_above_the_floor_is_read_at_the_new_tip(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(3, 12), tx(2, 11), tx(1, 10))
        rig.update([a])
        rig.server.place(a, tx(3), tx(2, 11), tx(1, 10))
        rig.server.best.discard(block(12))
        rig.server.at = block(13, "tip")
        calls = rig.poll([a])
        self.assertIn(("in_best_chain", block(12)), calls)
        self.assertIn(("head", (a, False)), calls)
        chain = rig.chain
        history = chain.history(a, chain.tip(1.0), 1.0)
        self.assertEqual(
            ids(history), [(txid(3), None), (txid(2), block(11)), (txid(1), block(10))]
        )
        self.assertTrue(history.complete)

    def test_a_new_tip_asks_again_the_blocks_of_the_newest_six_heights(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, *(tx(n, n) for n in range(8, 0, -1)))
        first = rig.update([a])
        self.assertEqual(
            {c for c in first if c[0] == "in_best_chain"},
            {("in_best_chain", block(n)) for n in range(1, 9)},
        )
        self.assertEqual([c for c in rig.poll([a]) if c[0] == "in_best_chain"], [])
        rig.server.at = block(9, "tip")
        asked = [c for c in rig.poll([a]) if c[0] == "in_best_chain"]
        self.assertEqual(set(asked), {("in_best_chain", block(n)) for n in range(3, 9)})

    def test_a_block_off_the_best_chain_has_its_history_read_whole(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, *(tx(n, n) for n in range(8, 0, -1)))
        rig.update([a])
        moved = tx(4, 4, "again")
        rig.server.place(a, *(moved if n == 4 else tx(n, n) for n in range(8, 0, -1)))
        rig.server.best.discard(block(4))
        rig.server.at = block(9, "tip")
        calls = rig.poll([a])
        self.assertIn(("head", (a, True)), calls)
        history = rig.chain.history(a, rig.chain.tip(1.0), 1.0)
        self.assertIn((txid(4), block(4, "again")), ids(history))
        rig.server.calls.clear()
        self.assertTrue(rig.chain.in_best_chain(block(4, "again"), 1.0))
        self.assertEqual(rig.server.calls, [])

    def test_once_a_day_each_history_is_read_whole_and_each_block_asked_again(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, *(tx(n, n) for n in range(8, 0, -1)))
        rig.update([a], [txid(1)])
        rig.clock.now += DAY
        calls = rig.update([a], [txid(1)])
        self.assertIn(("head", (a, True)), calls)
        self.assertIn(("transaction", txid(1)), calls)
        asked = {c for c in calls if c[0] == "in_best_chain"}
        self.assertEqual(asked, {("in_best_chain", block(n)) for n in range(1, 9)})

    def test_a_failed_poll_keeps_what_it_read_and_a_read_at_a_new_tip_goes_live(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a])
        old = rig.chain.tip(1.0)
        rig.server.down = True
        rig.poll([a])
        self.assertEqual(ids(rig.chain.history(a, old, 1.0)), [(txid(1), block(10))])
        rig.server.down = False
        rig.server.at = block(11, "tip")
        with mock.patch.object(rig.server, "head", side_effect=FuzzError("down")):
            rig.poll([a])
        self.assertEqual(rig.chain.tip(1.0), block(11, "tip"))
        rig.server.calls.clear()
        rig.chain.history(a, block(11, "tip"), 1.0)
        self.assertEqual(rig.server.calls, [("history", a)])

    def test_a_history_given_in_part_is_read_whole_at_the_next_poll(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        cut = Head((), (), False, False)
        with mock.patch.object(rig.server, "head", return_value=cut):
            rig.update([a])
        self.assertFalse(rig.chain.history(a, rig.chain.tip(1.0), 1.0).complete)
        self.assertIn(("head", (a, True)), rig.poll([a]))
        self.assertTrue(rig.chain.history(a, rig.chain.tip(1.0), 1.0).complete)

    def test_after_a_failed_tip_read_the_tip_is_read_live_until_one_succeeds(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a])
        read = rig.chain.read
        rig.server.down = True
        rig.poll([a])
        self.assertEqual(rig.chain.read, read)
        self.assertFalse(rig.chain.due())
        rig.server.calls.clear()
        with self.assertRaises(FuzzError):
            rig.chain.tip(1.0)
        self.assertEqual(rig.server.calls, [("tip", None)])
        rig.server.down = False
        rig.poll([a])
        self.assertEqual(rig.chain.read, rig.clock.now)
        rig.server.calls.clear()
        rig.chain.tip(1.0)
        self.assertEqual(rig.server.calls, [])

    def test_a_failed_tip_read_is_tried_again_at_the_next_poll(self) -> None:
        rig = Rig()
        rig.server.down = True
        self.assertEqual(rig.update([address(1)]), [("tip", None)])
        self.assertEqual(rig.update([address(1)]), [])
        self.assertEqual(rig.poll([address(1)]), [("tip", None)])

    def test_a_head_out_of_time_keeps_the_history_and_reads_from_it_at_the_next_poll(
        self,
    ) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(2), tx(1, 10))
        rig.update([a])
        rig.server.at = block(11, "tip")
        with mock.patch.object(rig.server, "head", return_value=Head((), (), False, False)):
            rig.poll([a])
        kept = rig.chain.kept_history(a)
        assert kept is not None
        self.assertEqual(ids(kept), [(txid(2), None), (txid(1), block(10))])
        self.assertTrue(kept.complete)
        rig.server.calls.clear()
        rig.chain.history(a, block(11, "tip"), 1.0)
        self.assertEqual(rig.server.calls, [("history", a)])
        self.assertEqual(rig.update([a]), [])
        self.assertIn(("head", (a, False)), rig.poll([a]))
        self.assertEqual(ids(rig.chain.history(a, block(11, "tip"), 1.0))[0], (txid(2), None))

    def test_a_failed_head_at_a_new_tip_is_tried_again_at_the_next_poll(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a])
        rig.server.at = block(11, "tip")
        with mock.patch.object(rig.server, "head", side_effect=FuzzError("down")):
            rig.poll([a])
        self.assertEqual(rig.update([a]), [])
        self.assertIn(("head", (a, False)), rig.poll([a]))

    def test_each_poll_reads_the_addresses_in_turn(self) -> None:
        rig = Rig()
        a, b, c = address(1), address(2), address(3)
        for n, found in enumerate((a, b, c)):
            rig.server.place(found, tx(n, 10))
        rig.update([a, b, c])
        firsts = set()
        for _ in range(3):
            heads = [asked for name, asked in rig.poll([a, b, c]) if name == "head"]
            firsts.add(heads[0])
        self.assertEqual(firsts, {(a, False), (b, False), (c, False)})

    def test_a_failed_daily_read_keeps_what_it_read(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10), tx(2, 9))
        rig.update([a], [txid(2)])
        rig.clock.now += DAY
        down = FuzzError("down")
        with (
            mock.patch.object(rig.server, "head", side_effect=down),
            mock.patch.object(rig.server, "transaction", side_effect=down),
            mock.patch.object(rig.server, "in_best_chain", side_effect=down),
        ):
            rig.update([a], [txid(2)])
        kept = rig.chain.kept_history(a)
        assert kept is not None
        self.assertEqual(ids(kept), [(txid(1), block(10)), (txid(2), block(9))])
        self.assertEqual(rig.chain.kept_transaction(txid(2)), tx(2, 9))
        rig.server.calls.clear()
        self.assertTrue(rig.chain.in_best_chain(block(10), 1.0))
        self.assertEqual(rig.server.calls, [])
        calls = rig.poll([a], [txid(2)])
        self.assertIn(("head", (a, True)), calls)
        self.assertIn(("transaction", txid(2)), calls)

    def test_a_whole_read_out_of_time_at_the_daily_read_keeps_the_history(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a])
        rig.clock.now += DAY
        with mock.patch.object(rig.server, "head", return_value=Head((), (), True, False)):
            rig.update([a])
        kept = rig.chain.kept_history(a)
        assert kept is not None
        self.assertEqual(ids(kept), [(txid(1), block(10))])
        self.assertTrue(kept.complete)
        self.assertIn(("head", (a, True)), rig.poll([a]))

    def test_a_history_off_the_best_chain_whose_whole_read_fails_is_dropped(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, *(tx(n, n) for n in range(8, 0, -1)))
        rig.update([a])
        rig.server.best.discard(block(4))
        rig.server.at = block(9, "tip")
        whole = FuzzError("down")

        def head(found: BitcoinAddress, kept: History | None, timeout: float) -> Head:
            if kept is None:
                raise whole
            return Server.head(rig.server, found, kept, timeout)

        with mock.patch.object(rig.server, "head", side_effect=head):
            rig.poll([a])
        self.assertIsNone(rig.chain.kept_history(a))
        self.assertIn(("head", (a, True)), rig.poll([a]))


class Transactions(unittest.TestCase):
    def test_a_transaction_is_read_once_and_one_in_the_mempool_again_at_a_new_tip(self) -> None:
        rig = Rig()
        for found in (tx(1, 10), tx(2)):
            rig.server.txs[found.transaction.txid] = found
        rig.server.best.add(block(10))
        both = [txid(1), txid(2)]
        calls = rig.update([], both)
        self.assertEqual(
            [c for c in calls if c[0] == "transaction"],
            [("transaction", txid(1)), ("transaction", txid(2))],
        )
        self.assertEqual([c for c in rig.poll([], both) if c[0] == "transaction"], [])
        rig.server.txs[txid(2)] = tx(2, 11)
        rig.server.best.add(block(11))
        rig.server.at = block(11, "tip")
        calls = rig.poll([], both)
        self.assertEqual([c for c in calls if c[0] == "transaction"], [("transaction", txid(2))])
        self.assertEqual(rig.chain.transaction(txid(2), 1.0), tx(2, 11))
        self.assertIn(("in_best_chain", block(11)), calls)

    def test_a_transaction_not_given_is_asked_again_once_the_tip_is_read_again(self) -> None:
        rig = Rig()
        self.assertIn(("transaction", txid(1)), rig.update([], [txid(1)]))
        self.assertEqual(rig.update([], [txid(1)]), [])
        rig.server.txs[txid(1)] = tx(1)
        self.assertIn(("transaction", txid(1)), rig.poll([], [txid(1)]))
        rig.server.calls.clear()
        self.assertEqual(rig.chain.transaction(txid(1), 1.0), tx(1))
        self.assertEqual(rig.server.calls, [])

    def test_what_is_no_longer_followed_is_no_longer_kept(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a], [txid(1)])
        rig.update([], [])
        tip = rig.chain.tip(1.0)
        rig.chain.history(a, tip, 1.0)
        rig.chain.transaction(txid(1), 1.0)
        rig.chain.in_best_chain(block(10), 1.0)
        self.assertEqual(
            [name for name, _ in rig.server.calls], ["history", "transaction", "in_best_chain"]
        )

    def test_a_transaction_in_a_block_off_the_best_chain_is_read_again_at_once(self) -> None:
        rig = Rig()
        rig.server.txs[txid(1)] = tx(1, 10)
        rig.server.best.add(block(10))
        rig.update([], [txid(1)])
        rig.server.best.discard(block(10))
        moved = tx(1, 10, "again")
        rig.server.txs[txid(1)] = moved
        rig.server.best.add(block(10, "again"))
        rig.server.at = block(11, "tip")
        calls = rig.poll([], [txid(1)])
        self.assertIn(("in_best_chain", block(10)), calls)
        self.assertIn(("transaction", txid(1)), calls)
        rig.server.calls.clear()
        self.assertEqual(rig.chain.transaction(txid(1), 1.0), moved)
        self.assertTrue(rig.chain.in_best_chain(block(10, "again"), 1.0))
        self.assertEqual(rig.server.calls, [])

    def test_a_failed_read_again_of_a_mempool_transaction_keeps_it(self) -> None:
        rig = Rig()
        rig.server.txs[txid(1)] = tx(1)
        rig.update([], [txid(1)])
        rig.server.at = block(5, "tip")
        with mock.patch.object(rig.server, "transaction", side_effect=FuzzError("down")):
            rig.poll([], [txid(1)])
        self.assertEqual(rig.chain.kept_transaction(txid(1)), tx(1))
        self.assertEqual(rig.update([], [txid(1)]), [])
        self.assertIn(("transaction", txid(1)), rig.poll([], [txid(1)]))

    def test_a_mempool_transaction_the_server_no_longer_gives_is_dropped(self) -> None:
        rig = Rig()
        rig.server.txs[txid(1)] = tx(1)
        rig.update([], [txid(1)])
        del rig.server.txs[txid(1)]
        rig.server.at = block(5, "tip")
        rig.poll([], [txid(1)])
        self.assertIsNone(rig.chain.kept_transaction(txid(1)))


class Lags(unittest.TestCase):
    def test_lag_counts_from_the_tip_read_due_and_names_each_history_not_current(self) -> None:
        rig = Rig()
        a, b = address(1), address(2)
        rig.server.place(a, tx(1, 10))
        rig.server.place(b, tx(2, 11))
        self.assertEqual(rig.chain.lag(), ChainLag(None, math.inf, ()))
        rig.update([a, b])
        self.assertEqual(rig.chain.lag(), ChainLag(rig.server.at, 0.0, ()))
        rig.clock.now += EVERY + 5.0
        self.assertEqual(rig.chain.lag().behind, 5.0)
        rig.server.at = block(1, "tip")
        head = rig.server.head

        def failing(found: BitcoinAddress, kept: History | None, timeout: float) -> Head:
            if found == b:
                raise FuzzError("down")
            return head(found, kept, timeout)

        with mock.patch.object(rig.server, "head", failing):
            rig.update([a, b])
        self.assertEqual(rig.chain.lag(), ChainLag(block(1, "tip"), 0.0, (b,)))
        rig.server.down = True
        rig.poll([a, b])
        rig.clock.now += 10.0
        self.assertEqual(rig.chain.lag(), ChainLag(block(1, "tip"), 10.0, (b,)))

    def test_a_history_given_in_part_is_named_and_once_closed_lag_names_nothing(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        cut = Head((), (), False, False)
        with mock.patch.object(rig.server, "head", return_value=cut):
            rig.update([a])
        self.assertEqual(rig.chain.lag().addresses, (a,))
        rig.poll([a])
        self.assertEqual(rig.chain.lag().addresses, ())
        rig.chain.close()
        self.assertEqual(rig.chain.lag(), ChainLag(None, 0.0, ()))


class OnFile(unittest.TestCase):
    def rig(self) -> Rig:
        """A Rig on a new file."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        found = Rig(Path(folder.name) / "kept.db")
        self.addCleanup(found.close)
        return found

    def kept(self) -> tuple[Rig, BitcoinAddress, ChainTx]:
        """A Rig whose update kept address 1's history, a payment in the
        mempool and one at height 10, and transaction 3 at height 11."""
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(2), tx(1, 10))
        proof = tx(3, 11)
        rig.server.txs[proof.transaction.txid] = proof
        rig.server.best.add(block(11))
        rig.update([a], [proof.transaction.txid])
        rig.chain.genesis(1.0)
        return rig, a, proof

    def test_without_a_file_no_header_is_read_and_a_header_asks_the_server(self) -> None:
        rig = Rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        self.assertNotIn("header", [name for name, _ in rig.update([a])])
        self.assertEqual(rig.chain.header(block(10), 1.0), header(block(10), TIME + 10))
        self.assertEqual(rig.server.calls, [("header", block(10))])

    def test_on_a_file_each_kept_block_s_header_is_read_once_and_answered(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(2), tx(1, 10))
        calls = rig.update([a])
        self.assertEqual([c for c in calls if c[0] == "header"], [("header", block(10))])
        self.assertEqual(rig.chain.header(block(10), 1.0), header(block(10), TIME + 10))
        self.assertEqual(rig.server.calls, [])
        rig.server.at = block(1, "tip")
        self.assertNotIn("header", [name for name, _ in rig.poll([a])])

    def test_a_header_whose_read_failed_is_read_at_the_next_update(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        with mock.patch.object(rig.server, "header", side_effect=FuzzError("down")):
            rig.update([a])
        self.assertIn(("header", block(10)), rig.update([a]))

    def test_a_fresh_start_answers_from_the_file_with_the_server_down(self) -> None:
        rig, a, proof = self.kept()
        tip = rig.server.at
        history = rig.chain.history(a, tip, 1.0)
        again = rig.restart()
        self.addCleanup(again.close)
        again.server.down = True
        chain = again.chain
        self.assertEqual(chain.genesis(1.0), GENESIS["regtest"])
        self.assertEqual(chain.tip(1.0), tip)
        self.assertEqual(chain.history(a, tip, 1.0), history)
        self.assertEqual(
            [found.time for found in chain.history(a, tip, 1.0).transactions], [None, TIME + 10]
        )
        self.assertTrue(chain.in_best_chain(block(10), 1.0))
        self.assertEqual(chain.transaction(proof.transaction.txid, 1.0), proof)
        self.assertEqual(chain.header(block(11), 1.0), header(block(11), TIME + 11))
        self.assertEqual(again.server.calls, [])
        self.assertEqual(again.update([a], [proof.transaction.txid]), [("genesis", None)])
        self.assertEqual(chain.tip(1.0), tip)
        self.assertEqual(chain.history(a, tip, 1.0), history)
        self.assertEqual(chain.lag(), ChainLag(tip, 100.0 - EVERY, ()))

    def test_a_fresh_start_catches_up_from_the_kept_floor_at_a_new_tip(self) -> None:
        rig, a, _ = self.kept()
        again = rig.restart()
        self.addCleanup(again.close)
        again.server.place(a, tx(4, 12), tx(1, 10))
        again.server.at = block(12, "tip")
        calls = again.update([a])
        self.assertEqual(calls[:2], [("genesis", None), ("tip", None)])
        self.assertIn(("in_best_chain", block(10)), calls)
        self.assertIn(("head", (a, False)), calls)
        self.assertNotIn(("head", (a, True)), calls)
        self.assertEqual([c for c in calls if c[0] == "header"], [("header", block(12))])
        tip = again.chain.tip(1.0)
        self.assertEqual(tip, block(12, "tip"))
        self.assertEqual(
            ids(again.chain.history(a, tip, 1.0)), [(txid(4), block(12)), (txid(1), block(10))]
        )
        self.assertEqual(again.chain.lag(), ChainLag(tip, 0.0, ()))

    def test_a_fresh_start_a_day_after_the_last_whole_read_reads_every_history_whole(
        self,
    ) -> None:
        rig, a, proof = self.kept()
        soon = rig.restart(DAY - 100.0)
        self.addCleanup(soon.close)
        self.assertIn(("head", (a, False)), soon.update([a], [proof.transaction.txid]))
        later = soon.restart(200.0)
        self.addCleanup(later.close)
        calls = later.update([a], [proof.transaction.txid])
        self.assertIn(("head", (a, True)), calls)
        self.assertIn(("transaction", proof.transaction.txid), calls)
        self.assertIn(("in_best_chain", block(10)), calls)

    def test_the_file_holds_only_what_is_followed_and_kept_at_the_kept_tip(self) -> None:
        rig = self.rig()
        a, b, c = address(1), address(2), address(3)
        rig.server.place(a, tx(1, 10))
        rig.server.place(b, tx(2, 11))
        rig.server.place(c, tx(3, 12))
        rig.update([a, b, c], [txid(1)])
        rig.chain.genesis(1.0)
        rig.server.at = block(1, "tip")
        head = rig.server.head

        def failing(found: BitcoinAddress, kept: History | None, timeout: float) -> Head:
            if found == b:
                raise FuzzError("down")
            return head(found, kept, timeout)

        with mock.patch.object(rig.server, "head", failing):
            rig.poll([a, b])
        self.assertIsNotNone(rig.chain.kept_history(b))
        again = rig.restart()
        self.addCleanup(again.close)
        again.server.down = True
        self.assertIsNotNone(again.chain.kept_history(a))
        self.assertIsNone(again.chain.kept_history(b))
        self.assertIsNone(again.chain.kept_history(c))
        self.assertIsNone(again.chain.kept_transaction(txid(1)))
        with self.assertRaises(FuzzError):
            again.chain.in_best_chain(block(12), 1.0)

    def test_a_chain_closed_writes_nothing_more_to_the_file(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        rig.update([a])
        rig.chain.close()
        rig.server.place(a, tx(2, 11), tx(1, 10))
        rig.server.at = block(1, "tip")
        rig.poll([a])
        assert rig.store is not None
        found = rig.store.chain_kept()
        assert found is not None
        self.assertEqual(found.tip, block(0, "tip"))

    def test_a_file_that_kept_no_chain_starts_as_memory_does(self) -> None:
        rig = self.rig()
        self.assertEqual(rig.chain.lag(), ChainLag(None, math.inf, ()))
        self.assertEqual(rig.chain.tip(1.0), rig.server.at)
        self.assertEqual(rig.server.calls, [("tip", None)])

    def stored(self, rig: Rig) -> ChainKept:
        """What rig's file keeps of the chain."""
        assert rig.store is not None
        found = rig.store.chain_kept()
        assert found is not None
        return found

    def test_a_fresh_start_reads_the_server_s_genesis_once_before_its_first_tip(self) -> None:
        rig, a, proof = self.kept()
        tip = rig.server.at
        again = rig.restart()
        self.addCleanup(again.close)
        self.assertEqual(again.chain.genesis(1.0), GENESIS["regtest"])
        self.assertEqual(again.server.calls, [])
        calls = again.update([a], [proof.transaction.txid])
        self.assertEqual(calls[:2], [("genesis", None), ("tip", None)])
        self.assertNotIn(("genesis", None), again.poll([a], [proof.transaction.txid]))
        self.assertEqual(again.chain.tip(1.0), tip)

    def test_a_fresh_start_whose_genesis_read_fails_reads_it_at_the_next_poll(self) -> None:
        rig, a, _ = self.kept()
        again = rig.restart()
        self.addCleanup(again.close)
        again.server.down = True
        self.assertEqual(again.update([a]), [("genesis", None)])
        self.assertEqual(again.update([a]), [])
        again.server.down = False
        self.assertEqual(again.poll([a])[:2], [("genesis", None), ("tip", None)])

    def test_a_fresh_start_on_a_server_of_another_chain_drops_the_file_s_and_reads_nothing(
        self,
    ) -> None:
        rig, a, proof = self.kept()
        kept = self.stored(rig)
        again = rig.restart()
        self.addCleanup(again.close)
        again.server.first = GENESIS["signet"]
        self.assertEqual(again.chain.genesis(1.0), GENESIS["regtest"])
        self.assertEqual(again.update([a], [proof.transaction.txid]), [("genesis", None)])
        self.assertEqual(again.chain.genesis(1.0), GENESIS["signet"])
        self.assertIsNone(again.chain.kept_history(a))
        self.assertIsNone(again.chain.kept_transaction(proof.transaction.txid))
        self.assertEqual(again.chain.lag(), ChainLag(None, math.inf, (a,)))
        self.assertEqual(again.poll([a], [proof.transaction.txid]), [])
        self.assertEqual(self.stored(again), kept)

    def test_a_file_kept_for_another_chain_is_not_answered_from_and_is_replaced(self) -> None:
        rig, a, _ = self.kept()
        rig.server.first = GENESIS["signet"]
        with self.assertLogs("loudpi.fuzz.kept_chain", "WARNING"):
            again = rig.restart(genesis=GENESIS["signet"])
        self.addCleanup(again.close)
        self.assertIsNone(again.chain.kept_history(a))
        self.assertEqual(again.chain.lag(), ChainLag(None, math.inf, ()))
        self.assertEqual(again.chain.genesis(1.0), GENESIS["signet"])
        self.assertEqual(again.server.calls, [("genesis", None)])
        self.assertEqual(again.update([a])[0], ("tip", None))
        self.assertEqual(self.stored(again).genesis, GENESIS["signet"])

    def test_the_file_s_tip_stands_after_a_failed_tip_read_only_up_to_stale_seconds(
        self,
    ) -> None:
        rig, a, _ = self.kept()
        tip = rig.server.at
        again = rig.restart(STALE - 10.0)
        self.addCleanup(again.close)
        again.server.down = True
        again.update([a])
        self.assertEqual(again.chain.tip(1.0), tip)
        again.clock.now += 10.0
        again.server.calls.clear()
        with self.assertRaises(FuzzError):
            again.chain.tip(1.0)
        self.assertEqual(again.server.calls, [("tip", None)])
        self.assertIsNotNone(again.chain.kept_history(a))

    def test_a_file_older_than_stale_gives_no_tip_until_one_is_read(self) -> None:
        rig, a, _ = self.kept()
        again = rig.restart(STALE + 1.0)
        self.addCleanup(again.close)
        again.server.down = True
        with self.assertRaises(FuzzError):
            again.chain.tip(1.0)
        again.server.down = False
        again.update([a])
        again.server.calls.clear()
        self.assertEqual(again.chain.tip(1.0), rig.server.at)
        self.assertEqual(again.server.calls, [])

    def test_a_block_whose_ask_again_failed_is_asked_again_after_a_restart(self) -> None:
        rig, a, proof = self.kept()
        rig.server.best.discard(block(10))
        rig.server.at = block(12, "tip")
        with mock.patch.object(rig.server, "in_best_chain", side_effect=FuzzError("down")):
            rig.poll([a], [proof.transaction.txid])
        self.assertTrue(rig.chain.in_best_chain(block(10), 1.0))
        again = rig.restart()
        self.addCleanup(again.close)
        self.assertFalse(again.chain.in_best_chain(block(10), 1.0))
        self.assertEqual(again.server.calls, [("in_best_chain", block(10))])
        self.assertIn(("in_best_chain", block(10)), again.update([a], [proof.transaction.txid]))

    def test_a_mempool_transaction_whose_read_again_failed_is_read_after_a_restart(self) -> None:
        rig = self.rig()
        rig.server.txs[txid(1)] = tx(1)
        rig.chain.genesis(1.0)
        rig.update([], [txid(1)])
        rig.server.at = block(5, "tip")
        with mock.patch.object(rig.server, "transaction", side_effect=FuzzError("down")):
            rig.poll([], [txid(1)])
        again = rig.restart()
        self.addCleanup(again.close)
        self.assertIn(("transaction", txid(1)), again.update([], [txid(1)]))

    def test_a_history_whose_daily_whole_read_failed_is_read_whole_after_a_restart(self) -> None:
        rig, a, proof = self.kept()
        rig.clock.now += DAY
        with mock.patch.object(rig.server, "head", side_effect=FuzzError("down")):
            rig.update([a], [proof.transaction.txid])
        again = rig.restart()
        self.addCleanup(again.close)
        history = again.chain.kept_history(a)
        assert history is not None
        self.assertFalse(history.complete)
        self.assertIn(("head", (a, True)), again.update([a], [proof.transaction.txid]))
        self.assertEqual(again.chain.lag().addresses, ())

    def test_an_update_s_reads_are_answered_from_before_its_headers_are_read(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        seen: list[History | None] = []

        def reading(found: BlockHash, timeout: float) -> bytes:
            seen.append(rig.chain.kept_history(a))
            return header(found, TIME)

        with mock.patch.object(rig.server, "header", side_effect=reading):
            rig.update([a])
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(seen[0])
        self.assertEqual(rig.chain.kept_header(block(10)), header(block(10), TIME))

    def test_an_update_reads_at_most_headers_headers_newest_first(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, *(tx(n, n) for n in range(HEADERS + 5, 0, -1)))
        calls = rig.update([a])
        read = [asked for name, asked in calls if name == "header"]
        self.assertEqual(read, [block(n) for n in range(HEADERS + 5, 5, -1)])
        read = [asked for name, asked in rig.update([a]) if name == "header"]
        self.assertEqual(read, [block(n) for n in range(5, 0, -1)])

    def test_a_server_that_gives_no_header_is_logged_once_and_asked_no_more(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(2, 11), tx(1, 10))
        with (
            mock.patch.object(rig.server, "header", side_effect=NotImplementedError) as asked,
            self.assertLogs("loudpi.fuzz.kept_chain", "ERROR"),
        ):
            rig.update([a])
        self.assertEqual(asked.call_count, 1)
        self.assertIsNotNone(rig.chain.kept_history(a))
        self.assertNotIn("header", [name for name, _ in rig.update([a])])

    def test_a_header_that_fails_otherwise_is_logged_and_read_at_the_next_update(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        with (
            mock.patch.object(rig.server, "header", side_effect=ValueError("odd")),
            self.assertLogs("loudpi.fuzz.kept_chain", "ERROR"),
        ):
            rig.update([a])
        self.assertIsNotNone(rig.chain.kept_history(a))
        self.assertIn(("header", block(10)), rig.update([a]))

    def test_a_header_not_80_bytes_long_is_not_kept(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        with mock.patch.object(rig.server, "header", return_value=bytes(79)):
            rig.update([a])
        self.assertIsNone(rig.chain.kept_header(block(10)))
        self.assertIn(("header", block(10)), rig.update([a]))

    def test_a_write_that_fails_is_logged_and_reads_answer_from_what_is_held(self) -> None:
        rig = self.rig()
        a = address(1)
        rig.server.place(a, tx(1, 10))
        assert rig.store is not None
        with (
            mock.patch.object(rig.store, "keep_chain", side_effect=FuzzError("full")),
            self.assertLogs("loudpi.fuzz.kept_chain", "ERROR"),
        ):
            rig.update([a])
        rig.server.calls.clear()
        tip = rig.chain.tip(1.0)
        self.assertEqual(ids(rig.chain.history(a, tip, 1.0)), [(txid(1), block(10))])
        self.assertEqual(rig.server.calls, [])
        rig.chain.genesis(1.0)
        self.assertEqual(self.stored(rig).tip, tip)

    def test_a_file_whose_chain_rows_do_not_read_is_logged_started_empty_and_replaced(
        self,
    ) -> None:
        rig, a, proof = self.kept()
        rig.chain.close()
        assert rig.store is not None and rig.file is not None
        rig.store.close()
        with closing(sqlite3.connect(rig.file)) as db, db:
            db.execute("UPDATE chain_transactions SET tx = 'not json'")
        with self.assertLogs("loudpi.fuzz.kept_chain", "ERROR"):
            again = Rig(rig.file, rig.server, rig.wall)
        self.addCleanup(again.close)
        self.assertEqual(again.chain.lag(), ChainLag(None, math.inf, ()))
        again.chain.genesis(1.0)
        again.update([a], [proof.transaction.txid])
        self.assertEqual(self.stored(again).transactions, {proof.transaction.txid: proof})


if __name__ == "__main__":
    unittest.main()
