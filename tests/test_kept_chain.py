"""kept.chain against a fake chain server and a fake clock: what it keeps
answered with no call, the rest passed to the server, the tip and each
head every poll, a reorg above the floor, the blocks of the newest six
heights asked again at a new tip, a history with a block off the best
chain read whole, the daily whole read, kept transactions, failures,
close and the lag report."""

import hashlib
import math
import time
import unittest
from collections.abc import Sequence
from unittest import mock

from loudpi.fuzz.kept_chain import DAY, ChainLag, KeptChain
from loudpi.fuzz.model.chain import Transaction
from loudpi.fuzz.model.values import BitcoinAddress, BlockHash, FuzzError, Txid
from loudpi.fuzz.network import GENESIS
from loudpi.fuzz.ports import ChainTx, Head, History

EVERY = 30.0

type Call = tuple[str, object]


def address(n: int) -> BitcoinAddress:
    return BitcoinAddress(b"\x00\x14" + hashlib.sha256(f"address {n}".encode()).digest()[:20])


def block(n: int, salt: str = "") -> BlockHash:
    return BlockHash(hashlib.sha256(f"block {n}{salt}".encode()).hexdigest())


def txid(n: int) -> Txid:
    return Txid(hashlib.sha256(f"tx {n}".encode()).hexdigest())


def tx(n: int, height: int | None = None, salt: str = "") -> ChainTx:
    """Transaction n, in the block at height, or in the mempool."""
    found = Transaction(txid(n), (), ())
    return ChainTx(found, None if height is None else block(height, salt), height)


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
    and the tip. It notes each call, and with down fails each one."""

    def __init__(self) -> None:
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
        return GENESIS["regtest"]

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
        self.note("header", asked)
        return bytes(80)

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        self.note("broadcast")
        return txid(99)


class Rig:
    def __init__(self) -> None:
        self.server = Server()
        self.clock = Clock()
        self.chain = KeptChain(self.server, EVERY, clock=self.clock)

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


if __name__ == "__main__":
    unittest.main()
