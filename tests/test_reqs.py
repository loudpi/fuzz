"""The REQs the kept loop sends one relay: followed items, merged and split
filters, the REQ budget, and paging back by until against a fake relay."""

import asyncio
import hashlib
import json
import unittest
from dataclasses import dataclass

from loudpi.fuzz import keep
from loudpi.fuzz.adapters import _reqs as reqs
from loudpi.fuzz.events.nip01 import JsonObject
from loudpi.fuzz.model.values import Key
from loudpi.fuzz.ports import Filter

P, Q = Key("a" * 64), Key("b" * 64)
PUB, DELETION, ADDR = 39741, 5, 3740


def coordinate(d: str, key: Key = P) -> Filter:
    return Filter(kinds=(PUB,), authors=(key,), tags=(("d", (d,)),))


def ds(count: int) -> list[str]:
    return [f"{n:064x}" for n in range(count)]


class Items(unittest.TestCase):
    def test_a_filter_splits_into_one_item_per_value_of_its_tag_or_else_its_authors(self) -> None:
        found = reqs.items([Filter(kinds=(PUB,), authors=(P,), tags=(("d", ("x", "y")),))])
        self.assertEqual(found, (coordinate("x"), coordinate("y")))
        found = reqs.items([Filter(kinds=(PUB, DELETION), authors=(P, Q))])
        self.assertEqual(
            found,
            (
                Filter(kinds=(PUB, DELETION), authors=(P,)),
                Filter(kinds=(PUB, DELETION), authors=(Q,)),
            ),
        )
        records = Filter(kinds=(ADDR,), tags=(("i", ("bitcoin:address:x", "bitcoin:address:y")),))
        self.assertEqual(len(reqs.items([records])), 2)

    def test_each_item_has_a_name_of_its_own_that_stays_the_same(self) -> None:
        names = {reqs.name(item) for item in reqs.items([coordinate("x"), coordinate("y")])}
        self.assertEqual(len(names), 2)
        self.assertEqual(reqs.name(coordinate("x")), reqs.name(coordinate("x")))


class Merged(unittest.TestCase):
    def test_items_of_one_kind_and_author_merge_into_lists_of_at_most_100_d_values(self) -> None:
        found = reqs.merged([coordinate(d) for d in ds(250)])
        self.assertEqual([len(dict(f.tags)["d"]) for f in found], [100, 100, 50])
        self.assertTrue(all(f.kinds == (PUB,) and f.authors == (P,) for f in found))
        self.assertEqual({d for f in found for d in dict(f.tags)["d"]}, set(ds(250)))

    def test_authors_merge_and_items_of_other_kinds_stay_apart(self) -> None:
        found = reqs.merged(
            [
                Filter(kinds=(PUB,), authors=(P,)),
                Filter(kinds=(PUB,), authors=(Q,)),
                coordinate("x"),
            ]
        )
        self.assertEqual(found, [Filter(kinds=(PUB,), authors=(P, Q)), coordinate("x")])


class Budget(unittest.TestCase):
    def test_two_subscriptions_stay_free_and_10_are_taken_when_nip11_gives_none(self) -> None:
        self.assertEqual(reqs.budget(None), 8)
        self.assertEqual(reqs.budget(20), 18)
        self.assertEqual(reqs.budget(2), 1)

    def test_a_req_holds_at_most_10_filters_and_what_does_not_fit_is_left(self) -> None:
        items = [Filter(kinds=(n,), authors=(P,)) for n in range(25)]
        plan = reqs.plan(items, 2)
        self.assertEqual([len(req) for req in plan.reqs], [10, 10])
        self.assertEqual(plan.followed, tuple(items[:20]))
        self.assertEqual(plan.left, tuple(items[20:]))

    def test_a_req_holds_at_most_32_kib_of_json(self) -> None:
        # Four filters of 100 d values each: about 6.8 KiB of JSON apiece.
        items = [coordinate(d, Key(f"{k:064x}")) for k in range(10) for d in ds(100)]
        plan = reqs.plan(items, 8)
        self.assertEqual(plan.left, ())
        for req in plan.reqs:
            size = len(json.dumps(["REQ", "0" * 16, *(reqs.live(f) for f in req)]).encode())
            self.assertLessEqual(size, reqs.SIZE)
        self.assertGreater(len(plan.reqs), 1)

    def test_a_live_filter_asks_for_one_stored_event_so_every_relay_ends_it(self) -> None:
        self.assertEqual(reqs.live(Filter(kinds=(PUB,), authors=(P,)))["limit"], 1)


def note(at: int, n: int = 0) -> JsonObject:
    id = hashlib.sha256(f"{at}:{n}".encode()).hexdigest()
    return {"id": id, "pubkey": P, "created_at": at, "kind": PUB, "tags": [], "content": ""}


class Relay:
    """A fake relay that gives at most limit events per REQ, newest first,
    whatever the REQ asks, and counts the REQs."""

    def __init__(self, events: list[JsonObject], limit: int) -> None:
        self.events, self.limit, self.asked = events, limit, 0

    async def ask(self, filter: Filter) -> list[JsonObject] | None:
        self.asked += 1
        found = keep.ranked([e for e in self.events if keep.matches(filter, e)])
        return found[: min(self.limit, filter.limit or self.limit)]


@dataclass(frozen=True, slots=True)
class Read:
    """What paged() found, and the ids of the events in the pages it asked."""

    unsure: tuple[int, ...]
    largest: int
    ids: frozenset[str]


def paged(relay: Relay, until: int | None, largest: int = 0, since: int | None = None) -> Read:
    asked = Filter(kinds=(PUB,), authors=(P,), since=since)
    ids: set[str] = set()

    async def ask(filter: Filter) -> list[JsonObject] | None:
        page = await relay.ask(filter)
        ids.update(e["id"] for e in page or ())
        return page

    found = asyncio.run(reqs.paged(ask, asked, until, largest))
    assert found is not None
    return Read(found.unsure, found.largest, frozenset(ids))


class Paging(unittest.TestCase):
    def test_pages_shorter_than_asked_still_read_every_event(self) -> None:
        events = [note(1000 + n) for n in range(10)] + [note(1005, 1)]
        found = paged(Relay(events, limit=3), until=2000)
        self.assertEqual(found.ids, {e["id"] for e in events})
        self.assertEqual(found.unsure, ())
        self.assertEqual(found.largest, 3)

    def test_more_events_in_one_second_than_a_page_holds_moves_on_and_names_the_second(
        self,
    ) -> None:
        crowd = [note(1500, n) for n in range(5)]
        older = [note(1400), note(1300)]
        found = paged(Relay(crowd + older, limit=3), until=2000, largest=3)
        self.assertEqual(found.unsure, (1500,))
        self.assertLessEqual({e["id"] for e in older}, found.ids)
        self.assertEqual(len(found.ids & {e["id"] for e in crowd}), 3)

    def test_a_page_cut_short_gives_the_relay_s_page_size_within_the_read(self) -> None:
        crowd = [note(1500, n) for n in range(5)]
        found = paged(Relay([note(1600), *crowd, note(1400)], limit=3), until=2000)
        self.assertEqual((found.unsure, found.largest), ((1500,), 3))
        self.assertIn(note(1400)["id"], found.ids)

    def test_a_last_page_shorter_than_a_page_seen_before_ends_the_read_sure(self) -> None:
        relay = Relay([note(1000)], limit=500)
        self.assertEqual(paged(relay, until=2000, largest=40).unsure, ())
        self.assertEqual(relay.asked, 2)

    def test_one_event_read_with_no_page_size_known_is_read_sure(self) -> None:
        found = paged(Relay([note(1000)], limit=500), until=None)
        self.assertEqual((found.unsure, found.largest), ((), 0))

    def test_with_no_until_the_read_starts_at_the_newest_event_one_dated_ahead_among_them(
        self,
    ) -> None:
        events = [note(1000 + n) for n in range(5)] + [note(10**10)]
        found = paged(Relay(events, limit=3), until=None)
        self.assertEqual(found.ids, {e["id"] for e in events})

    def test_since_bounds_the_read(self) -> None:
        events = [note(1000 + n) for n in range(10)]
        found = paged(Relay(events, limit=3), until=2000, since=1005)
        self.assertEqual(found.ids, {e["id"] for e in events[5:]})

    def test_a_page_not_read_whole_fails_the_read(self) -> None:
        async def failing(_: Filter) -> list[JsonObject] | None:
            return None

        found = asyncio.run(reqs.paged(failing, Filter(kinds=(PUB,)), 2000, 0))
        self.assertIsNone(found)


if __name__ == "__main__":
    unittest.main()
