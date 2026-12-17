"""The shapes of ports.py: a Filter as NIP-01 writes it, its limit under a
query's cap, and the report a query gives of each relay, which a store can
fill as well as the relay adapter; and a kept History brought up to date
with a Head."""

import unittest
from collections.abc import Mapping, Sequence

from loudpi.fuzz.model.chain import Transaction
from loudpi.fuzz.model.values import BlockHash, Key, RefusedError, Txid
from loudpi.fuzz.ports import (
    CAP,
    ChainTx,
    Filter,
    Head,
    History,
    RelayAnswer,
    RelayReport,
    Relays,
    kept_up,
)

AUTHOR = Key("a" * 64)
ID = "b" * 64


class Filters(unittest.TestCase):
    def test_a_filter_writes_only_the_fields_it_holds(self) -> None:
        self.assertEqual(Filter(kinds=(1,)).as_json(), {"kinds": [1]})

    def test_a_filter_writes_ids_since_until_and_limit_as_nip01_names_them(self) -> None:
        found = Filter(
            kinds=(1, 5),
            authors=(AUTHOR,),
            tags=(("d", ("x",)),),
            ids=(ID,),
            since=10,
            until=20,
            limit=3,
        ).as_json()
        self.assertEqual(
            found,
            {
                "ids": [ID],
                "kinds": [1, 5],
                "authors": [AUTHOR],
                "#d": ["x"],
                "since": 10,
                "until": 20,
                "limit": 3,
            },
        )

    def test_a_since_and_until_of_zero_are_written(self) -> None:
        self.assertEqual(Filter(kinds=(1,), since=0, until=0).as_json()["since"], 0)
        self.assertEqual(Filter(kinds=(1,), since=0, until=0).as_json()["until"], 0)

    def test_a_cap_bounds_the_limit_and_gives_one_to_a_filter_without(self) -> None:
        self.assertEqual(Filter(kinds=(1,)).capped(5).limit, 5)
        self.assertEqual(Filter(kinds=(1,), limit=9).capped(5).limit, 5)
        self.assertEqual(Filter(kinds=(1,), limit=2).capped(5).limit, 2)
        self.assertEqual(Filter(kinds=(1,)).capped(CAP).limit, CAP)

    def test_a_cap_below_one_is_refused(self) -> None:
        for cap in (0, -1):
            with self.subTest(cap=cap), self.assertRaises(RefusedError):
                Filter(kinds=(1,)).capped(cap)

    def test_a_limit_below_one_is_refused(self) -> None:
        for limit in (0, -1):
            with self.subTest(limit=limit), self.assertRaises(RefusedError):
                Filter(kinds=(1,), limit=limit)

    def test_a_since_or_until_below_zero_is_refused(self) -> None:
        for since, until in ((-1, None), (None, -1)):
            with self.subTest(since=since, until=until), self.assertRaises(RefusedError):
                Filter(kinds=(1,), since=since, until=until)

    def test_an_id_that_is_not_64_lowercase_hex_characters_is_refused(self) -> None:
        for id in ("B" * 64, "b" * 63, "z" * 64, ""):
            with self.subTest(id=id), self.assertRaises(RefusedError):
                Filter(kinds=(1,), ids=(ID, id))


class Reports(unittest.TestCase):
    def test_an_answer_made_as_before_has_no_reports_and_no_outboxes(self) -> None:
        found = RelayAnswer(events=(), missed=("wss://relay.example",))
        self.assertEqual((found.reports, found.outboxes), ((), ()))

    def test_a_report_says_what_one_relay_did(self) -> None:
        found = RelayReport("wss://relay.example", eose=True)
        self.assertEqual((found.capped, found.error, found.ids), (False, None, ()))

    def test_a_store_fills_the_port_as_a_relay_does(self) -> None:
        class Store:
            """Kept events, answered as a relay that sent them all."""

            def query(
                self,
                filters: Sequence[Filter],
                relays: Sequence[str],
                *,
                outbox: Sequence[Key],
                timeout: float,
                cap: int = CAP,
                named: Sequence[str] = (),
            ) -> RelayAnswer:
                report = RelayReport("kept", eose=True, ids=(ID,))
                return RelayAnswer(events=(), missed=(), reports=(report,))

            def send(
                self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
            ) -> tuple[()]:
                return ()

        store: Relays = Store()
        found = store.query([Filter(kinds=(1,))], [], outbox=(), timeout=1.0, cap=2)
        self.assertEqual(found.reports[0].ids, (ID,))


def tx(n: int, height: int | None = None, block: int | None = None) -> ChainTx:
    """Transaction n, in the mempool with no height, else confirmed at
    height in the block numbered block, the height's own unless given."""
    found = Transaction(Txid(f"{n:064x}"), (), ())
    if height is None:
        return ChainTx(found, None)
    return ChainTx(found, BlockHash(f"{block or height:064x}"), height)


class KeptUp(unittest.TestCase):
    """kept_up: below the floor, the oldest confirmed transaction of the
    head, the kept history stands; above it only the head counts."""

    def test_a_chain_tx_made_as_before_has_no_height(self) -> None:
        self.assertIsNone(ChainTx(tx(1).transaction, BlockHash("ab" * 32)).height)

    def test_a_chain_tx_made_as_before_has_no_time(self) -> None:
        self.assertIsNone(ChainTx(tx(1).transaction, BlockHash("ab" * 32), 5).time)

    def test_new_transactions_come_first_and_those_below_the_floor_stay(self) -> None:
        kept = History((tx(6), tx(2, 8), tx(1, 5)), True)
        head = Head((tx(5),), (tx(4, 12), tx(3, 10)), whole=False, complete=True)
        found = kept_up(kept, head)
        self.assertEqual(found, History((tx(5), tx(4, 12), tx(3, 10), tx(2, 8), tx(1, 5)), True))

    def test_a_reorg_above_the_floor_leaves_only_what_the_head_holds(self) -> None:
        kept = History(
            (
                tx(3, 10),  # its block left the best chain
                tx(4, 9, 90),  # at the floor's height, in another block
                tx(2, 9),  # in the floor's block
                tx(1, 5),
                tx(8, 11),  # mined again, higher
            ),
            True,
        )
        head = Head((), (tx(8, 12), tx(7, 11), tx(9, 9)), whole=False, complete=True)
        found = kept_up(kept, head)
        self.assertEqual(found.transactions, (tx(8, 12), tx(7, 11), tx(9, 9), tx(2, 9), tx(1, 5)))

    def test_a_transaction_with_no_height_stays_only_in_the_floors_block(self) -> None:
        floor = BlockHash(f"{9:064x}")
        same = ChainTx(tx(2).transaction, floor)
        other = ChainTx(tx(1).transaction, BlockHash(f"{5:064x}"))
        found = kept_up(History((same, other), True), Head((), (tx(3, 9),), False, True))
        self.assertEqual(found, History((tx(3, 9), same), False))

    def test_a_floor_with_no_height_places_only_what_its_block_holds(self) -> None:
        floor = ChainTx(tx(3).transaction, BlockHash(f"{9:064x}"))
        kept = History((tx(2, 9), tx(1, 5)), True)
        found = kept_up(kept, Head((), (floor,), whole=False, complete=True))
        self.assertEqual(found, History((floor, tx(2, 9)), False))

    def test_a_kept_transaction_the_head_holds_needs_no_place(self) -> None:
        kept = History((ChainTx(tx(4).transaction, BlockHash(f"{10:064x}")),), True)
        found = kept_up(kept, Head((), (tx(4, 10), tx(3, 9)), whole=False, complete=True))
        self.assertEqual(found, History((tx(4, 10), tx(3, 9)), True))

    def test_a_whole_head_replaces_every_confirmed_transaction(self) -> None:
        kept = History((tx(2, 9), tx(1, 5)), complete=False)
        found = kept_up(kept, Head((), (tx(2, 9),), whole=True, complete=True))
        self.assertEqual(found, History((tx(2, 9),), True))

    def test_a_head_that_is_not_whole_leaves_an_incomplete_kept_history_incomplete(
        self,
    ) -> None:
        kept = History((tx(2, 8),), complete=False)
        found = kept_up(kept, Head((), (tx(3, 10),), whole=False, complete=True))
        self.assertEqual(found, History((tx(3, 10), tx(2, 8)), False))

    def test_a_head_out_of_time_before_any_chain_page_keeps_every_confirmed_one(self) -> None:
        kept = History((tx(6), tx(2, 8), tx(1, 5)), True)
        found = kept_up(kept, Head((tx(5),), (), whole=False, complete=False))
        self.assertEqual(found, History((tx(5), tx(2, 8), tx(1, 5)), False))

    def test_a_confirmed_copy_replaces_a_mempool_one(self) -> None:
        kept = History((tx(1, 5),), True)
        found = kept_up(kept, Head((tx(3), tx(1)), (tx(3, 10),), whole=False, complete=True))
        self.assertEqual(found.transactions, (tx(3, 10), tx(1, 5)))


if __name__ == "__main__":
    unittest.main()
