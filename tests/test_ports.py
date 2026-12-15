"""The shapes of ports.py: a Filter as NIP-01 writes it, its limit under a
query's cap, and the report a query gives of each relay, which a store can
fill as well as the relay adapter."""

import unittest
from collections.abc import Mapping, Sequence

from loudpi.fuzz.model.values import Key, RefusedError
from loudpi.fuzz.ports import CAP, Filter, RelayAnswer, RelayReport, Relays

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


if __name__ == "__main__":
    unittest.main()
