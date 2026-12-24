"""The keep rules, MemoryStore and FileStore: the newest version per
coordinate, every kind 5 kept, each cap, the ids negentropy is given, and
the marks, each class run against both stores; and a file reopened, with
what kept.chain keeps in it. A store takes events already checked, so
these events carry only the fields a store reads and no signature."""

import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from collections.abc import Sequence
from dataclasses import fields
from pathlib import Path
from unittest import mock

import loudpi.fuzz as fuzz_package
from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import keep
from loudpi.fuzz.events.nip01 import JsonObject
from loudpi.fuzz.file import FileStore
from loudpi.fuzz.keep import Caps, Event
from loudpi.fuzz.memory import MemoryStore, Tables
from loudpi.fuzz.model.chain import Transaction
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    BlockHash,
    Coordinate,
    FuzzError,
    Key,
    RefusedError,
    Sats,
    Txid,
)
from loudpi.fuzz.ports import (
    Added,
    ChainKept,
    ChainStore,
    ChainTx,
    Filter,
    Follows,
    History,
    KeptBlock,
    Refused,
    Store,
)
from loudpi.fuzz.wire import Output

P, Q, K1, K2, K3 = (Key(c * 64) for c in "abcde")
X, Y, Z = "bc1qxxxx", "bc1qyyyy", "bc1qzzzz"
RELAY = "wss://relay.example"
ADDR, PUB, PROOF = fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND
SET, DELETION, RELAY_LIST = 30003, 5, 10002
PROFILE, NOTE, MUTES, FILES = 0, 1, 10000, 10063


def event(kind: int, key: str, at: int, *tags: tuple[str, str], salt: str = "") -> Event:
    """An event of kind by key at created_at at, its id the hash of the rest."""
    id = hashlib.sha256(f"{kind}{key}{at}{tags}{salt}".encode()).hexdigest()
    return {
        "id": id,
        "pubkey": key,
        "created_at": at,
        "kind": kind,
        "tags": [list(tag) for tag in tags],
        "content": "",
        "sig": "",
    }


def record(key: str, address: str, at: int = 1) -> Event:
    return event(ADDR, key, at, ("bitcoin", address), ("i", "bitcoin:address:" + address.lower()))


def publication(key: str, d: str, at: int = 1, salt: str = "") -> Event:
    return event(PUB, key, at, ("d", d), salt=salt)


class InMemory(unittest.TestCase):
    """Runs its tests against a MemoryStore."""

    def store(self, caps: Caps | None = None) -> Store:
        return MemoryStore(caps)


class InFile(InMemory):
    """Runs its tests against a FileStore in a new folder."""

    def folder(self) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return Path(folder.name)

    def store(self, caps: Caps | None = None) -> Store:
        store = FileStore(self.folder() / "kept.db", caps)
        self.addCleanup(store.close)
        return store


def ids(store: Store, *filters: Filter) -> set[object]:
    return {e["id"] for e in store.events(filters or (Filter(kinds=()),))}


class Newest(InMemory):
    def test_the_newest_version_per_coordinate_stays_and_a_tie_goes_to_the_lowest_id(self) -> None:
        store = self.store()
        old = publication(P, "f" * 64, 1)
        ties = sorted((publication(P, "f" * 64, 2, salt=s) for s in "xy"), key=lambda e: e["id"])
        store.add([ties[1], old, ties[0]])
        self.assertEqual(ids(store), {ties[0]["id"]})
        found = set(store.items([Filter(kinds=(PUB,), authors=(P,))]))
        self.assertEqual(found, {(str(e["id"]), int(str(e["created_at"]))) for e in (old, *ties)})

    def test_an_older_version_after_a_newer_one_is_refused(self) -> None:
        store = self.store()
        new, old = publication(P, "f" * 64, 2), publication(P, "f" * 64, 1)
        self.assertEqual(store.add([new]).kept, (new["id"],))
        self.assertEqual(store.add([old]), Added())
        self.assertEqual(ids(store), {new["id"]})

    def test_one_relay_list_per_author(self) -> None:
        store = self.store()
        lists = [event(RELAY_LIST, P, at, ("r", RELAY)) for at in (1, 3, 2)]
        store.add(lists)
        self.assertEqual(ids(store), {lists[1]["id"]})

    def test_an_event_held_again_is_not_kept_twice(self) -> None:
        store = self.store()
        one = publication(P, "f" * 64)
        store.add([one])
        self.assertEqual(store.add([one]), Added())


class Deletions(InMemory):
    def test_every_kind_5_stays_and_hides_nothing_the_store_holds(self) -> None:
        store = self.store()
        held = publication(P, "f" * 64, 1)
        at = f"{PUB}:{P}:{'f' * 64}"
        rec = record(P, X)
        kinds_5 = [
            event(DELETION, P, 2, ("e", str(held["id"]))),
            event(DELETION, P, 3, ("a", at)),
            event(DELETION, P, 4, ("e", str(rec["id"]))),
        ]
        store.add([held, rec, *kinds_5])
        self.assertEqual(ids(store), {held["id"], rec["id"], *(e["id"] for e in kinds_5)})

    def test_over_its_cap_a_kind_5_naming_nothing_held_goes_first(self) -> None:
        store = self.store(Caps(deletions=2))
        held = publication(P, "f" * 64)
        naming = event(DELETION, P, 1, ("e", str(held["id"])))
        free = event(DELETION, P, 2, ("e", "0" * 64))
        late = event(DELETION, P, 3, ("e", "1" * 64))
        store.add([held, naming, free])
        added = store.add([late])
        self.assertEqual(added.dropped, (free["id"],))
        self.assertEqual(added.keys, ((P, DELETION),))
        self.assertEqual(ids(store), {held["id"], naming["id"], late["id"]})

    def test_over_its_cap_a_kind_5_is_dropped_when_every_one_names_a_held_event(self) -> None:
        store = self.store(Caps(deletions=1))
        held = publication(P, "f" * 64)
        naming = event(DELETION, P, 1, ("a", f"{PUB}:{P}:{'f' * 64}"))
        late = event(DELETION, P, 2, ("e", "1" * 64))
        store.add([held, naming])
        self.assertEqual(store.add([late]).dropped, (late["id"],))
        self.assertEqual(ids(store), {held["id"], naming["id"]})


class Capped(InMemory):
    def test_over_the_publication_cap_the_newest_coordinates_stay_and_one_is_named(self) -> None:
        store = self.store(Caps(publications=2))
        first, second, third = (
            publication(P, c * 64, at) for c, at in (("a", 1), ("b", 3), ("c", 2))
        )
        store.add([first, second])
        added = store.add([third])
        self.assertEqual(added.dropped, (first["id"],))
        self.assertEqual(added.coordinates, (f"{PUB}:{P}:{'a' * 64}",))
        self.assertEqual(ids(store), {second["id"], third["id"]})
        older = publication(P, "d" * 64, 0)
        self.assertEqual(store.add([older]).coordinates, (f"{PUB}:{P}:{'d' * 64}",))

    def test_over_the_proof_cap_the_newest_coordinates_stay(self) -> None:
        store = self.store(Caps(proofs=1))
        old, new = (event(PROOF, Q, at, ("d", c * 64)) for c, at in (("a", 1), ("b", 2)))
        store.add([old, new])
        self.assertEqual(ids(store), {new["id"]})

    def test_only_followed_sets_are_kept(self) -> None:
        store = self.store()
        store.follow(Follows(sets=frozenset({Coordinate(f"{SET}:{P}:mine")})))
        mine, other = (event(SET, P, 1, ("d", d)) for d in ("mine", "other"))
        store.add([mine, other])
        self.assertEqual(ids(store), {mine["id"]})

    def test_a_key_with_three_addresses_is_kept_with_two(self) -> None:
        store = self.store()
        records = [record(P, a) for a in (X, Y, Z)]
        added = store.add(records)
        self.assertEqual(added.dropped, (records[2]["id"],))
        self.assertEqual((added.keys, added.coordinates), ((), ()))
        self.assertEqual(ids(store), {records[0]["id"], records[1]["id"]})

    def test_a_record_naming_a_followed_address_is_kept_beyond_two_addresses(self) -> None:
        store = self.store()
        store.follow(Follows(addresses=frozenset({Z})))
        records = [record(P, a) for a in (X, Y, Z)]
        self.assertEqual(store.add(records).dropped, ())

    def test_the_newest_record_per_key_and_address_stays(self) -> None:
        store = self.store()
        old, new = record(P, X, 1), record(P, X.upper(), 2)
        store.add([old, new])
        self.assertEqual(ids(store), {new["id"]})

    def test_a_third_key_naming_a_followed_address_is_refused_then_brought_back(self) -> None:
        store = self.store()
        store.follow(Follows(keys=frozenset({P}), addresses=frozenset({X, Y})))
        own, one, two, third = record(P, X), record(K1, X), record(K2, X), record(K3, X)
        added = store.add([own, one, two, third])
        self.assertEqual((added.dropped, added.keys), ((third["id"],), ((K3, ADDR),)))
        self.assertEqual(ids(store), {own["id"], one["id"], two["id"]})
        self.assertIn((third["id"], 1), store.items([Filter(kinds=(ADDR,))]))
        second = record(K3, Y)
        self.assertEqual(set(store.add([second]).kept), {second["id"], third["id"]})
        self.assertEqual(ids(store), {own["id"], one["id"], two["id"], third["id"], second["id"]})

    def test_a_key_s_records_set_aside_come_back_once_per_address_the_newest(self) -> None:
        store = self.store()
        store.follow(Follows(addresses=frozenset({X, Y})))
        store.add([record(k, a) for k in (K1, K2) for a in (X, Y)])
        old, new = record(K3, X, 1), record(K3, X, 2)
        self.assertEqual(store.add([old, new]).kept, ())
        again = record(K3, Y, 3)
        self.assertEqual(set(store.add([again]).kept), {again["id"], new["id"]})
        self.assertNotIn(old["id"], ids(store))

    def test_a_record_set_aside_comes_back_when_its_key_names_an_address_not_followed(
        self,
    ) -> None:
        store = self.store()
        store.follow(Follows(addresses=frozenset({X})))
        store.add([record(K1, X), record(K2, X)])
        aside, other = record(K3, X), record(K3, Z)
        store.add([aside])
        self.assertEqual(set(store.add([other]).kept), {other["id"], aside["id"]})

    def test_a_record_brought_back_replaces_an_older_one_held_at_its_place(self) -> None:
        store = self.store()
        store.follow(Follows(addresses=frozenset({X, Y})))
        store.add([record(k, a) for k in (K1, K2) for a in (X, Y)])
        new, old = record(K3, Y, 2), record(K3, Y, 1)
        store.add([new])
        store.follow(Follows(addresses=frozenset({X})))
        self.assertEqual(store.add([old]).kept, (old["id"],))
        named = record(K3, X)
        added = store.add([named])
        self.assertEqual(set(added.kept), {named["id"], new["id"]})
        self.assertNotIn(old["id"], ids(store))
        self.assertIn((old["id"], 1), store.items([Filter(kinds=(ADDR,))]))

    def test_following_an_address_forgets_the_records_refused_for_it(self) -> None:
        store = self.store()
        store.follow(Follows(keys=frozenset({P}), addresses=frozenset({X})))
        store.add([record(K1, X), record(K2, X)])
        late = record(K3, X)
        store.add([late])
        store.follow(Follows(keys=frozenset({P, K3}), addresses=frozenset({X})))
        self.assertNotIn((late["id"], 1), store.items([Filter(kinds=(ADDR,))]))
        self.assertEqual(store.add([late]).kept, (late["id"],))

    def test_a_record_set_aside_then_refused_does_not_come_back(self) -> None:
        store = self.store()
        store.follow(Follows(addresses=frozenset({X})))
        store.add([record(K1, X), record(K2, X)])
        aside = record(K3, X)
        store.add([aside])
        store.refuse([keep.entry(aside)])
        other = record(K3, Z)
        self.assertEqual(store.add([other]).kept, (other["id"],))

    def test_the_refused_table_forgets_the_oldest_recorded_first(self) -> None:
        store = self.store(Caps(refused=2))
        entries = [Refused(c * 64, at, f"1:{P}:") for c, at in (("a", 5), ("b", 1), ("c", 3))]
        store.refuse(entries)
        found = {id for id, _ in store.items([Filter(kinds=(1,))])}
        self.assertEqual(found, {"b" * 64, "c" * 64})

    def test_a_cap_below_one_is_refused(self) -> None:
        for field in fields(Caps):
            with self.subTest(field.name), self.assertRaises(RefusedError):
                Caps(**{field.name: 0})

    def test_the_caps_of_0_3_0_keep_their_places_and_extra_comes_last(self) -> None:
        caps = Caps(2, 2, 2000, 2000, 2000, 500, 2, 7, 9, 11)
        self.assertEqual((caps.events, caps.refused, caps.extra), (7, 9, 11))


class TooLarge(InMemory):
    """What a store refused as too large, by the filters asked."""

    WANTED = Filter(kinds=(3,), authors=(Key(P),))

    def refused(self, id: str, at: int) -> Refused:
        return Refused(id * 64, at, f"3:{P}:", too_large=True)

    def test_a_refusal_for_size_is_named_to_the_filters_that_may_match_it(self) -> None:
        store = self.store()
        store.refuse([self.refused("a", 5), Refused("b" * 64, 6, f"3:{Q}:")])
        self.assertEqual(store.too_large([self.WANTED]), ((3, P),))
        self.assertEqual(store.too_large([Filter(kinds=(3,), authors=(Key(Q),))]), ())
        self.assertEqual(store.too_large([Filter(kinds=(1,))]), ())

    def test_what_is_held_is_looked_at_only_for_filters_that_cover_one(self) -> None:
        asked: list[list[Filter]] = []

        def select(filters: Sequence[Filter]) -> list[list[JsonObject]]:
            asked.append(list(filters))
            return [[] for _ in filters]

        other = Filter(kinds=(1,))
        self.assertEqual(keep.too_large([other, self.WANTED], [], select), ())
        self.assertEqual(keep.too_large([other], [self.refused("a", 5)], select), ())
        self.assertEqual(asked, [])
        found = keep.too_large([other, self.WANTED], [self.refused("a", 5)], select)
        self.assertEqual((found, asked), (((3, P),), [[self.WANTED]]))

    def test_a_refusal_for_size_forgotten_is_not_named(self) -> None:
        store = self.store(Caps(refused=1))
        store.refuse([self.refused("a", 5)])
        store.refuse([Refused("b" * 64, 6, f"3:{Q}:")])
        self.assertEqual(store.too_large([self.WANTED]), ())

    def test_an_event_once_refused_for_size_is_taken_when_it_comes_again(self) -> None:
        store = self.store()
        store.follow(Follows(extra=frozenset({self.WANTED})))
        found = event(3, P, 5)
        store.refuse([Refused(found["id"], 5, f"3:{P}:", too_large=True)])
        self.assertEqual(store.add([found]).kept, (found["id"],))
        self.assertEqual(store.too_large([self.WANTED]), ())

    def test_a_newer_held_version_replaces_it_and_an_older_does_not(self) -> None:
        for at, expected in ((4, ((3, P),)), (6, ())):
            store = self.store()
            store.follow(Follows(extra=frozenset({self.WANTED})))
            self.assertEqual(len(store.add([event(3, P, at)]).kept), 1)
            store.refuse([self.refused("a", 5)])
            self.assertEqual(store.too_large([self.WANTED]), expected)


class Whole(InMemory):
    def test_arrivals_fill_the_store_derived_keys_go_first_then_it_is_full(self) -> None:
        store = self.store(Caps(events=3))
        store.follow(Follows(keys=frozenset({P})))
        derived = [publication(Q, c * 64, 1) for c in "ab"]
        own = [publication(P, c * 64, 1) for c in "abcd"]
        store.add(derived)
        added = store.add(own[:2])
        self.assertEqual((added.dropped, added.keys), ((derived[0]["id"],), ((Q, PUB),)))
        added = store.add(own[2:3])
        self.assertEqual(added.dropped, (derived[1]["id"],))
        self.assertFalse(added.full)
        added = store.add(own[3:])
        self.assertEqual(
            (added.dropped, added.keys, added.full), ((own[3]["id"],), ((P, PUB),), True)
        )
        self.assertEqual(ids(store), {e["id"] for e in own[:3]})
        self.assertIn((own[3]["id"], 1), store.items([Filter(kinds=(PUB,))]))

    def test_an_event_taken_from_a_derived_key_comes_back_once_the_key_is_named(self) -> None:
        store = self.store(Caps(events=2))
        store.follow(Follows(keys=frozenset({P})))
        taken, mine = publication(Q, "a" * 64), publication(P, "a" * 64)
        store.add([taken, mine, publication(P, "b" * 64)])
        pubs = [Filter(kinds=(PUB,))]
        store.follow(Follows(keys=frozenset({P}), addresses=frozenset({X})))
        self.assertIn((taken["id"], 1), store.items(pubs))
        self.assertEqual(store.add([taken]).kept, ())
        store.follow(Follows(keys=frozenset({Q})))
        self.assertNotIn((taken["id"], 1), store.items(pubs))
        added = store.add([taken])
        self.assertEqual((added.kept, added.dropped), ((taken["id"],), (mine["id"],)))

    def test_an_own_event_dropped_while_full_comes_back_once_room_is_made(self) -> None:
        store = self.store(Caps(events=2))
        store.follow(Follows(keys=frozenset({P, Q})))
        mine, late = publication(P, "a" * 64), publication(Q, "b" * 64)
        store.add([mine, publication(Q, "a" * 64)])
        self.assertTrue(store.add([late]).full)
        store.follow(Follows(keys=frozenset({Q})))
        self.assertNotIn((late["id"], 1), store.items([Filter(kinds=(PUB,))]))
        added = store.add([late])
        self.assertEqual(
            (added.kept, added.dropped, added.full), ((late["id"],), (mine["id"],), False)
        )

    def test_own_events_stored_first_go_first_once_their_key_is_not_named(self) -> None:
        store = self.store(Caps(events=3))
        store.follow(Follows(keys=frozenset({P})))
        old = [publication(P, c * 64) for c in "ab"]
        first = publication(Q, "a" * 64)
        store.add([*old, first])
        self.assertEqual(store.add([publication(Q, "b" * 64)]).dropped, (first["id"],))
        store.follow(Follows(keys=frozenset({Q})))
        self.assertEqual(store.add([publication(Q, "c" * 64)]).dropped, (old[0]["id"],))

    def test_records_naming_a_followed_address_go_after_every_other_derived_event(self) -> None:
        store = self.store(Caps(events=4))
        store.follow(Follows(keys=frozenset({P}), addresses=frozenset({X})))
        records = [record(k, X) for k in (P, K1, K2)]
        store.add(records)
        first, second = publication(Q, "a" * 64), publication(Q, "b" * 64)
        store.add([first])
        self.assertEqual(store.add([second]).dropped, (first["id"],))
        self.assertEqual(store.add([publication(P, "a" * 64)]).dropped, (second["id"],))
        added = store.add([publication(P, "b" * 64)])
        self.assertEqual((added.dropped, added.full), ((records[1]["id"],), False))

    def test_a_derived_kind_5_goes_only_after_the_event_it_names(self) -> None:
        store = self.store(Caps(events=2))
        store.follow(Follows(keys=frozenset({P})))
        target = publication(Q, "a" * 64)
        withdrawn = event(DELETION, Q, 2, ("e", str(target["id"])))
        store.add([withdrawn, target])
        self.assertEqual(store.add([publication(P, "a" * 64)]).dropped, (target["id"],))
        self.assertEqual(store.add([publication(P, "b" * 64)]).dropped, (withdrawn["id"],))

    def test_a_derived_kind_5_naming_a_followed_set_held_stays_with_it(self) -> None:
        store = self.store(Caps(events=2))
        mine = Coordinate(f"{SET}:{Q}:mine")
        store.follow(Follows(keys=frozenset({P}), sets=frozenset({mine})))
        held = event(SET, Q, 1, ("d", "mine"))
        withdrawn = event(DELETION, Q, 2, ("e", str(held["id"])))
        store.add([held, withdrawn])
        own = publication(P, "a" * 64)
        added = store.add([own])
        self.assertEqual((added.dropped, added.full), ((own["id"],), True))
        self.assertEqual(ids(store), {held["id"], withdrawn["id"]})

    def test_a_followed_set_stays_while_its_key_s_other_events_go(self) -> None:
        store = self.store(Caps(events=2))
        store.follow(Follows(keys=frozenset({P}), sets=frozenset({Coordinate(f"{SET}:{Q}:mine")})))
        mine, other = event(SET, Q, 1, ("d", "mine")), publication(Q, "a" * 64)
        store.add([mine, other])
        added = store.add([publication(P, "a" * 64)])
        self.assertEqual((added.dropped, added.full), ((other["id"],), False))
        self.assertIn(mine["id"], ids(store))


class Items(InMemory):
    def test_items_hold_kept_capped_refused_and_superseded_ids_of_the_filters(self) -> None:
        store = self.store(Caps(publications=1))
        old, new = publication(P, "a" * 64, 1), publication(P, "a" * 64, 2)
        capped = publication(P, "b" * 64, 0)
        store.add([old, new, capped])
        store.refuse([Refused("c" * 64, 4, f"{PUB}:{P}:{'c' * 64}")])
        store.refuse([Refused("d" * 64, 4, f"{PUB}:{Q}:{'d' * 64}")])
        found = set(store.items([Filter(kinds=(PUB,), authors=(P,))]))
        expected = {(str(e["id"]), int(str(e["created_at"]))) for e in (old, new, capped)}
        self.assertEqual(found, expected | {("c" * 64, 4)})
        narrow = Filter(kinds=(PUB,), authors=(P,), tags=(("d", ("a" * 64,)),))
        self.assertEqual({id for id, _ in store.items([narrow])}, {old["id"], new["id"]})

    def test_a_refused_record_is_offered_by_its_i_tag_whatever_its_bitcoin_tag(self) -> None:
        store = self.store()
        named = ("i", "bitcoin:address:" + X)
        bare = event(ADDR, Q, 1, named)
        other = event(ADDR, Q, 2, ("bitcoin", Y), named)
        store.refuse([keep.entry(bare), keep.entry(other)])
        naming = Filter(kinds=(ADDR,), tags=(("i", ("bitcoin:address:" + X,)),))
        self.assertEqual({id for id, _ in store.items([naming])}, {bare["id"], other["id"]})

    def test_events_match_filters_as_nip01_reads_them_newest_first_within_a_limit(self) -> None:
        store = self.store()
        found = [publication(P, c * 64, at) for c, at in (("a", 1), ("b", 3), ("c", 2))]
        store.add([*found, record(P, X)])
        answer = store.events([Filter(kinds=(PUB,), authors=(P,), limit=2)])
        self.assertEqual([e["id"] for e in answer], [found[1]["id"], found[2]["id"]])
        by_i = Filter(kinds=(ADDR,), tags=(("i", ("bitcoin:address:" + X,)),))
        self.assertEqual(len(store.events([by_i])), 1)
        self.assertEqual(store.events([Filter(kinds=(PUB,), since=2, until=2)])[0], found[2])

    def test_events_dated_past_2_to_the_63_are_held_refused_and_read_exactly(self) -> None:
        store = self.store(Caps(publications=1))
        far = 2**64 - 1
        unread = event(1, P, far)
        self.assertEqual(store.add([unread]), Added())
        store.refuse([Refused("e" * 64, far, f"1:{P}:")])
        found = set(store.items([Filter(kinds=(1,))]))
        self.assertEqual(found, {(str(unread["id"]), far), ("e" * 64, far)})
        new, old = publication(P, "a" * 64, far), publication(P, "b" * 64, far - 1)
        self.assertEqual(store.add([new, old]).dropped, (old["id"],))
        self.assertEqual(ids(store, Filter(kinds=(PUB,), since=2**63)), {new["id"]})
        self.assertEqual(ids(store, Filter(kinds=(PUB,), until=far - 1)), set())

    def test_a_filter_by_id_or_by_kind_and_author_reads_only_its_events(self) -> None:
        store = self.store()
        store.add([publication(Q, f"{n:064x}") for n in range(300)])
        mine = publication(P, "a" * 64)
        store.add([mine])
        by_d = Filter(kinds=(PUB,), authors=(P,), tags=(("d", ("a" * 64,)),))
        with mock.patch.object(keep, "matches", wraps=keep.matches) as seen:
            self.assertEqual(ids(store, Filter(kinds=(PUB,), authors=(P,))), {mine["id"]})
            self.assertEqual(ids(store, Filter(kinds=(), ids=(str(mine["id"]),))), {mine["id"]})
            self.assertEqual({id for id, _ in store.items([by_d])}, {mine["id"]})
        self.assertEqual(seen.call_count, 3)

    def test_a_held_event_does_not_change_with_a_copy_given_or_read(self) -> None:
        store = self.store()
        one = publication(P, "a" * 64)
        store.add([one])
        one["tags"][0][1] = "b" * 64
        tags = store.events([Filter(kinds=())])[0]["tags"]
        assert isinstance(tags, list)
        tags.append(["d", "c" * 64])
        self.assertEqual(store.events([Filter(kinds=())])[0]["tags"], [["d", "a" * 64]])

    def test_a_filter_by_d_finds_a_held_event_by_any_of_its_d_tags(self) -> None:
        store = self.store()
        store.follow(Follows(sets=frozenset({Coordinate(f"{SET}:{P}:mine")})))
        mine = event(SET, P, 1, ("d", "mine"), ("d", "also"))
        store.add([mine])
        also = Filter(kinds=(SET,), authors=(P,), tags=(("d", ("also",)),))
        self.assertEqual(ids(store, also), {mine["id"]})


class Marks(InMemory):
    def test_marks_are_kept_per_relay_and_item(self) -> None:
        store = self.store()
        store.mark(RELAY, [f"{P}:publisher", "i:x"], 100)
        store.mark("wss://other.example", ["i:x"], 50)
        store.mark(RELAY, ["i:x"], 120)
        self.assertEqual(store.marks(RELAY), {f"{P}:publisher": 100, "i:x": 120})
        self.assertEqual(store.marks("wss://other.example"), {"i:x": 50})
        self.assertEqual(store.marks("wss://none.example"), {})


class Threads(InMemory):
    def test_a_store_is_read_on_one_thread_while_another_writes(self) -> None:
        store = self.store()
        keys = [Key(f"{n:064x}") for n in range(4000)]
        written = [publication(key, "a" * 64) for key in keys]
        everything = (Filter(kinds=()),)
        errors: list[BaseException] = []

        def write() -> None:
            for start in range(0, len(written), 20):
                store.add(written[start : start + 20])

        writer = threading.Thread(target=write)
        writer.start()
        while writer.is_alive():
            try:
                store.events(everything)
                store.items(everything)
            except RuntimeError as error:
                errors.append(error)
                break
        writer.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(store.events(everything)), len(written))
        store.close()


class Indexes(unittest.TestCase):
    def test_a_key_none_of_whose_events_is_held_leaves_no_index(self) -> None:
        tables = Tables()
        for one in (publication(P, "a" * 64), record(P, X)):
            tables.put(one)
            tables.take(str(one["id"]))
        found = (tables.held, tables.places, tables.by, tables.tagged, tables.records)
        self.assertEqual(found, ({}, {}, {}, {}, {}))

    def test_an_event_taken_out_of_a_file_leaves_no_row(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "kept.db"
            store = FileStore(path, Caps(publications=1))
            store.add([publication(P, "a" * 64, 1, salt="d"), publication(P, "b" * 64, 2)])
            store.close()
            with sqlite3.connect(path) as db:
                rows = {
                    t: db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("held", "ds")
                }
            db.close()
        self.assertEqual(rows, {"held": 1, "ds": 1})

    def test_a_full_key_and_a_read_by_kind_parse_only_the_events_they_need(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            store = FileStore(Path(folder) / "kept.db", Caps(publications=100))
            held = [publication(P, f"{n:064x}", n + 1) for n in range(100)]
            store.add([*held, record(Q, X)])
            with mock.patch("json.loads", wraps=json.loads) as parsed:
                newer = publication(P, "a" * 64, 500)
                self.assertEqual(store.add([newer]).dropped, (held[0]["id"],))
                self.assertEqual(len(store.events([Filter(kinds=(ADDR,))])), 1)
                self.assertEqual(len(store.events([Filter(kinds=(PUB,), since=500)])), 1)
            store.close()
        self.assertLessEqual(parsed.call_count, 4)

    def test_a_commit_that_fails_leaves_the_held_count_as_the_file_holds_it(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            store = FileStore(Path(folder) / "kept.db")
            store.add([publication(P, "a" * 64)])
            real = store.db

            def fail(*given: object) -> None:
                real.rollback()
                raise sqlite3.OperationalError("database is locked")

            failing = mock.MagicMock()
            failing.__enter__.return_value = real
            failing.__exit__.side_effect = fail
            with (
                mock.patch.object(store, "db", failing),
                self.assertRaises(sqlite3.OperationalError),
            ):
                store.add([publication(P, "b" * 64)])
            found = store.rows.total()
            store.close()
        self.assertEqual(found, 1)

    def test_two_held_events_at_one_place_are_refused_by_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "kept.db"
            FileStore(path).close()
            with sqlite3.connect(path) as db, self.assertRaises(sqlite3.IntegrityError):
                for id in "ab":
                    db.execute(
                        "INSERT INTO held (id, kind, key, created, place, event)"
                        " VALUES (?, 1, ?, 1, 'x', '{}')",
                        (id, P),
                    )
            db.close()


class Extra(InMemory):
    """Events of the filters a program names beside the Fuzz kinds."""

    def test_an_event_an_extra_filter_matches_is_kept_the_newest_per_coordinate(self) -> None:
        store = self.store()
        named = Filter(kinds=(PROFILE, FILES, SET), authors=(P,))
        store.follow(Follows(extra=frozenset({named})))
        old, new = event(PROFILE, P, 1), event(PROFILE, P, 2)
        files, books = event(FILES, P, 1, ("server", RELAY)), event(SET, P, 1, ("d", "books"))
        other = event(PROFILE, Q, 1)
        store.add([old, new, files, books, other])
        self.assertEqual(ids(store), {new["id"], files["id"], books["id"]})
        self.assertEqual(
            {id for id, _ in store.items([Filter(kinds=(PROFILE,))])},
            {old["id"], new["id"], other["id"]},
        )

    def test_over_the_extra_cap_the_newest_stay_and_the_coordinate_or_key_is_named(self) -> None:
        store = self.store(Caps(extra=1))
        named = Filter(kinds=(SET, NOTE), authors=(P,))
        store.follow(Follows(extra=frozenset({named})))
        first, second = event(SET, P, 1, ("d", "a")), event(SET, P, 2, ("d", "b"))
        store.add([first])
        added = store.add([second])
        self.assertEqual(added.dropped, (first["id"],))
        self.assertEqual(added.coordinates, (f"{SET}:{P}:a",))
        old, late = event(NOTE, P, 1), event(NOTE, P, 2)
        store.add([late])
        added = store.add([old])
        self.assertEqual((added.dropped, added.keys), ((old["id"],), ((P, NOTE),)))
        self.assertEqual(ids(store), {second["id"], late["id"]})

    def test_a_followed_set_an_extra_filter_also_matches_is_kept_past_the_extra_cap(
        self,
    ) -> None:
        store = self.store(Caps(extra=1))
        mine = Coordinate(f"{SET}:{P}:mine")
        named = Filter(kinds=(SET,), authors=(P,))
        store.follow(Follows(sets=frozenset({mine}), extra=frozenset({named})))
        lists = [event(SET, P, 1, ("d", "mine")), event(SET, P, 2, ("d", "other"))]
        store.add(lists)
        self.assertEqual(ids(store), {e["id"] for e in lists})

    def test_events_of_extra_filters_stay_while_derived_events_go(self) -> None:
        store = self.store(Caps(events=2))
        mutes = Filter(kinds=(MUTES,), authors=(Q,))
        store.follow(Follows(keys=frozenset({P}), extra=frozenset({mutes})))
        derived, muted = publication(K1, "a" * 64), event(MUTES, Q, 1)
        store.add([derived, muted])
        added = store.add([publication(P, "a" * 64)])
        self.assertEqual((added.dropped, added.full), ((derived["id"],), False))
        self.assertIn(muted["id"], ids(store))
        added = store.add([publication(P, "b" * 64)])
        self.assertTrue(added.full)
        self.assertIn(muted["id"], ids(store))

    def test_an_event_refused_before_an_extra_filter_named_it_is_read_again(self) -> None:
        store = self.store()
        profile = event(PROFILE, P, 1)
        store.add([profile])
        named = Filter(kinds=(PROFILE,), authors=(P,))
        self.assertEqual(store.items([named]), ((profile["id"], 1),))
        store.follow(Follows(extra=frozenset({named})))
        self.assertEqual(store.items([named]), ())
        self.assertEqual(store.add([profile]).kept, (profile["id"],))

    def test_an_extra_event_the_whole_store_s_cap_took_comes_back_once_named(self) -> None:
        store = self.store(Caps(events=1))
        mutes = Filter(kinds=(MUTES,), authors=(Q,))
        store.follow(Follows(keys=frozenset({P}), extra=frozenset({mutes})))
        muted = event(MUTES, Q, 1)
        store.add([muted])
        store.follow(Follows(keys=frozenset({P})))
        store.add([publication(P, "a" * 64)])
        self.assertIn((muted["id"], 1), store.items([mutes]))
        store.follow(Follows(keys=frozenset({P}), extra=frozenset({mutes})))
        self.assertEqual(store.items([mutes]), ())


class Followed(InMemory):
    """Events of a filter the program names that decide no payment."""

    named = Filter(kinds=(NOTE,), authors=(Q, K1))

    def follows(self, *keys: Key) -> Follows:
        extra = frozenset({self.named})
        return Follows(keys=frozenset(keys), addresses=frozenset({X}), extra=extra)

    def test_past_their_total_cap_the_oldest_goes_and_is_named(self) -> None:
        store = self.store(Caps(followed=2))
        store.follow(self.follows())
        notes = [event(NOTE, Q, 1), event(NOTE, K1, 2), event(NOTE, Q, 3)]
        store.add(notes[:2])
        added = store.add(notes[2:])
        self.assertEqual(
            (added.dropped, added.keys, added.full), ((notes[0]["id"],), ((Q, NOTE),), False)
        )
        self.assertEqual(ids(store), {e["id"] for e in notes[1:]})

    def test_they_count_for_none_once_their_key_is_named(self) -> None:
        store = self.store(Caps(followed=1))
        store.follow(self.follows())
        store.add([event(NOTE, Q, 1)])
        store.follow(self.follows(Q))
        self.assertEqual(store.add([event(NOTE, Q, 2)]).dropped, ())

    def test_they_push_out_no_record_and_no_proof(self) -> None:
        store = self.store(Caps(events=3))
        store.follow(self.follows())
        decides = [record(K1, X), record(K2, "bcrt1qother"), event(PROOF, P, 1, ("d", "c" * 64))]
        store.add(decides)
        note = event(NOTE, Q, 1)
        added = store.add([note])
        self.assertEqual((added.dropped, added.full), ((note["id"],), False))
        self.assertEqual(ids(store), {e["id"] for e in decides})

    def test_they_go_before_an_arriving_record_does(self) -> None:
        store = self.store(Caps(events=2))
        store.follow(self.follows())
        notes = [event(NOTE, Q, 1), event(NOTE, K1, 2)]
        store.add(notes)
        records = [record(K2, X), record(K3, "bcrt1qother")]
        store.add(records)
        self.assertEqual(ids(store), {e["id"] for e in records})


class Deleted(InMemory):
    """A followed filter's kind 5."""

    named = Filter(kinds=(NOTE, DELETION), authors=(Q, K1))

    def follow(self, caps: Caps) -> Store:
        store = self.store(caps)
        extra = frozenset({self.named})
        store.follow(Follows(addresses=frozenset({X}), extra=extra))
        return store

    def deletion(self, key: str, at: int, gone: Event | None = None) -> Event:
        target = str(gone["id"]) if gone else f"{at:064x}"
        return event(DELETION, key, at, ("e", target))

    def test_deletions_alone_push_out_no_record(self) -> None:
        for caps in (Caps(events=3, followed=2), Caps(events=3)):
            with self.subTest(caps=caps):
                store = self.follow(caps)
                held = record(K2, X)
                store.add([held])
                store.add([self.deletion(key, at) for at in range(10, 20) for key in (Q, K1)])
                self.assertIn(held["id"], ids(store))
                self.assertLessEqual(len(ids(store)), 3)

    def test_a_note_a_dropped_kind_5_may_name_is_not_held_and_is_named(self) -> None:
        store = self.follow(Caps(followed=1))
        note = event(NOTE, Q, 5)
        store.add([self.deletion(Q, 9, note), self.deletion(K1, 9)])
        added = store.add([note])
        self.assertEqual((added.kept, added.dropped, added.keys), ((), (note["id"],), ((Q, NOTE),)))
        later = event(NOTE, Q, 10)
        self.assertEqual(store.add([later]).kept, (later["id"],))

    def test_a_kind_5_goes_only_after_the_note_it_names(self) -> None:
        store = self.follow(Caps(followed=2))
        note = event(NOTE, Q, 5)
        deleted = self.deletion(Q, 9, note)
        store.add([deleted, note])
        added = store.add([event(NOTE, K1, 6)])
        self.assertEqual(added.dropped, (note["id"],))
        self.assertIn(deleted["id"], ids(store))

    def test_a_kind_5_the_refused_table_forgot_refuses_nothing(self) -> None:
        store = self.follow(Caps(followed=1, refused=2))
        note = event(NOTE, Q, 5)
        store.add([self.deletion(Q, 9, note), self.deletion(K1, 9)])
        self.assertEqual(store.add([event(NOTE, Q, 4)]).kept, ())
        store.add([event(FILES, Q, at) for at in (1, 2)])
        self.assertEqual(store.add([note]).kept, (note["id"],))

    def test_the_followed_cap_takes_no_record_a_kind_5_names(self) -> None:
        store = self.store(Caps(followed=1))
        extra = frozenset({Filter(kinds=(DELETION,), authors=(K1,))})
        store.follow(Follows(addresses=frozenset({X}), extra=extra))
        held = record(K1, X)
        first, second = self.deletion(K1, 2, held), self.deletion(K1, 3)
        store.add([held, first])
        added = store.add([second])
        self.assertEqual(added.dropped, (second["id"],))
        self.assertEqual(ids(store), {held["id"], first["id"]})


class DeletedInFile(InFile, Deleted):
    pass


class FollowedInFile(InFile, Followed):
    pass


class NewestInFile(InFile, Newest):
    pass


class DeletionsInFile(InFile, Deletions):
    pass


class CappedInFile(InFile, Capped):
    pass


class WholeInFile(InFile, Whole):
    pass


class ItemsInFile(InFile, Items):
    pass


class ExtraInFile(InFile, Extra):
    pass


class MarksInFile(InFile, Marks):
    pass


class ThreadsInFile(InFile, Threads):
    pass


class TooLargeInFile(InFile, TooLarge):
    def test_a_file_without_the_column_opens_and_takes_it(self) -> None:
        path = self.folder() / "kept.db"
        store = FileStore(path)
        store.refuse([Refused("b" * 64, 1, f"3:{P}:")])
        store.close()
        with sqlite3.connect(path) as db:
            db.execute("DROP INDEX refused_large")
            db.execute("ALTER TABLE refused DROP COLUMN too_large")
        db.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        self.assertEqual(again.too_large([self.WANTED]), ())
        again.refuse([self.refused("a", 5)])
        self.assertEqual(again.too_large([self.WANTED]), ((3, P),))


class Reopened(InFile):
    def test_a_reopened_file_holds_what_it_held(self) -> None:
        path = self.folder() / "kept.db"
        store = FileStore(path, Caps(publications=1))
        old, new = publication(P, "a" * 64, 1), publication(P, "a" * 64, 2)
        capped = publication(P, "b" * 64, 0)
        rec = record(Q, X)
        store.add([old, new, capped, rec])
        store.refuse([Refused("c" * 64, 4, f"{PUB}:{P}:{'c' * 64}")])
        store.mark(RELAY, ["i:x"], 100)
        everything = [Filter(kinds=())]
        events, items = store.events(everything), set(store.items(everything))
        store.close()
        again = FileStore(path, Caps(publications=1))
        self.addCleanup(again.close)
        self.assertEqual(again.events(everything), events)
        self.assertEqual(set(again.items(everything)), items)
        self.assertEqual(again.marks(RELAY), {"i:x": 100})
        self.assertEqual(again.add([old, capped]), Added())
        later = publication(P, "d" * 64, 3)
        self.assertEqual(again.add([later]).dropped, (new["id"],))

    def test_a_reopened_file_keeps_its_follows_and_brings_back_a_record_set_aside(self) -> None:
        path = self.folder() / "kept.db"
        follows = Follows(keys=frozenset({P}), addresses=frozenset({X, Y}))
        store = FileStore(path)
        store.follow(follows)
        aside = record(K3, X)
        store.add([record(K1, X), record(K2, X), aside])
        store.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        late = record(Q, X)
        self.assertEqual(again.add([late]).dropped, (late["id"],))
        again.follow(follows)
        second = record(K3, Y)
        self.assertEqual(set(again.add([second]).kept), {second["id"], aside["id"]})

    def test_a_file_store_made_on_one_thread_is_read_on_another(self) -> None:
        path = self.folder() / "kept.db"
        made: list[Store] = []
        one = publication(P, "a" * 64)

        def write() -> None:
            store = FileStore(path)
            store.add([one])
            made.append(store)

        writer = threading.Thread(target=write)
        writer.start()
        writer.join()
        self.addCleanup(made[0].close)
        self.assertEqual(ids(made[0]), {one["id"]})

    def test_a_reopened_file_keeps_its_extra_filters(self) -> None:
        path = self.folder() / "kept.db"
        named = Filter(kinds=(PROFILE, SET), authors=(P,), tags=(("d", ("books",)),))
        store = FileStore(path)
        store.follow(Follows(extra=frozenset({named})))
        store.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        books = event(SET, P, 1, ("d", "books"))
        self.assertEqual(again.add([books]).kept, (books["id"],))

    def test_a_file_of_layout_2_opens_with_no_extra_filters_and_keeps_them_after(self) -> None:
        path = self.folder() / "kept.db"
        follows = Follows(keys=frozenset({P}))
        FileStore(path).close()
        with sqlite3.connect(path) as db:
            db.execute("ALTER TABLE follows DROP COLUMN extra")
            db.execute("INSERT INTO follows VALUES (?, '[]', '[]')", (json.dumps([P]),))
            db.execute("PRAGMA user_version = 2")
            for table in CHAIN_TABLES:
                db.execute(f"DROP TABLE {table}")
        db.close()
        store = FileStore(path)
        self.assertEqual(store.follows, follows)
        named = Filter(kinds=(PROFILE,), authors=(Q,))
        store.follow(Follows(keys=frozenset({P}), extra=frozenset({named})))
        store.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        self.assertEqual(again.follows.extra, frozenset({named}))

    def test_a_file_of_a_later_layout_is_refused(self) -> None:
        path = self.folder() / "kept.db"
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA user_version = 99")
        db.close()
        with self.assertRaises(RefusedError):
            FileStore(path)

    def test_a_file_that_is_not_a_store_is_refused_and_left_as_it_was(self) -> None:
        folder = self.folder()
        text, other = folder / "text.db", folder / "other.db"
        text.write_bytes(b"not a database" * 100)
        with sqlite3.connect(other) as db:
            db.execute("CREATE TABLE notes (body TEXT)")
        db.close()
        for path in (text, other):
            with self.subTest(path.name), self.assertRaises(RefusedError):
                FileStore(path)
        with sqlite3.connect(other) as db:
            names = [name for (name,) in db.execute("SELECT name FROM sqlite_master")]
        db.close()
        self.assertEqual(names, ["notes"])

    def test_a_closed_file_store_refuses_each_call(self) -> None:
        store = FileStore(self.folder() / "kept.db")
        store.close()
        with self.assertRaises(RefusedError):
            store.events([Filter(kinds=())])
        with self.assertRaises(RefusedError):
            store.follow(Follows())


CHAIN_TABLES = ("chain", "chain_histories", "chain_transactions", "chain_blocks")


def paid(n: int) -> BitcoinAddress:
    return BitcoinAddress(b"\x00\x14" + hashlib.sha256(f"address {n}".encode()).digest()[:20])


def hash_of(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def chain_tx(n: int, height: int | None = None) -> ChainTx:
    """Transaction n paying address n and spending from address n + 1, at
    height in its own block at its time, or in the mempool."""
    outputs = (Output(paid(n), Sats(1000)), Output(b"\x6a\x01\x00", Sats(0)))
    found = Transaction(Txid(hash_of(f"tx {n}")), outputs, (Output(paid(n + 1), Sats(5000)),))
    if height is None:
        return ChainTx(found, None)
    return ChainTx(found, BlockHash(hash_of(f"block {height}")), height, 1_700_000_000 + height)


def kept_chain(*heights: int) -> ChainKept:
    """kept.chain's state: address 1's history, a payment in the mempool
    and one at each height; address 2's, empty and not complete;
    transaction 9 at the first height; and each block, the first with no
    header read and no best chain asked."""
    txs = (chain_tx(0), *(chain_tx(h, h) for h in heights))
    blocks = {
        BlockHash(hash_of(f"block {h}")): KeptBlock(
            h, None if n == 0 else bytes([h]) * 80, 1_700_000_000 + h, None if n == 0 else True
        )
        for n, h in enumerate(heights)
    }
    return ChainKept(
        genesis=BlockHash(hash_of("genesis")),
        tip=BlockHash(hash_of(f"tip {max(heights)}")),
        read=1_800_000_000.5,
        day=1_799_990_000.25,
        histories={paid(1): History(txs, True), paid(2): History((), False)},
        transactions={Txid(hash_of("tx 9")): chain_tx(9, heights[0])},
        blocks=blocks,
    )


class ChainInFile(InFile):
    def file(self) -> FileStore:
        store = FileStore(self.folder() / "kept.db")
        self.addCleanup(store.close)
        return store

    def test_a_file_store_keeps_the_chain_and_a_memory_store_does_not(self) -> None:
        self.assertIs(fuzz_package.ChainStore, ChainStore)
        self.assertIs(fuzz_package.ChainKept, ChainKept)
        self.assertIs(fuzz_package.KeptBlock, KeptBlock)
        store = self.file()
        self.assertIsInstance(store, ChainStore)
        self.assertNotIsInstance(MemoryStore(), ChainStore)
        self.assertIsNone(store.chain_kept())

    def test_a_reopened_file_holds_the_chain_kept(self) -> None:
        path = self.folder() / "kept.db"
        store = FileStore(path)
        kept = kept_chain(10, 11)
        store.keep_chain(kept)
        self.assertEqual(store.chain_kept(), kept)
        store.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        self.assertEqual(again.chain_kept(), kept)

    def test_keeping_again_drops_what_is_gone_and_holds_what_changed(self) -> None:
        path = self.folder() / "kept.db"
        store = FileStore(path)
        store.keep_chain(kept_chain(10, 11))
        later = kept_chain(11, 12)
        moved = dict(later.histories)
        del moved[paid(2)]
        store.keep_chain(ChainKept(later.genesis, later.tip, 5.0, 6.0, moved, {}, later.blocks))
        store.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        found = again.chain_kept()
        assert found is not None
        self.assertEqual(found.histories, moved)
        self.assertEqual(found.transactions, {})
        self.assertEqual(found.blocks, later.blocks)
        self.assertEqual((found.tip, found.read, found.day), (later.tip, 5.0, 6.0))

    def test_a_chain_with_no_tip_or_genesis_yet_is_kept(self) -> None:
        store = self.file()
        empty = ChainKept(None, None, None, 7.0, {}, {}, {})
        store.keep_chain(empty)
        self.assertEqual(store.chain_kept(), empty)

    def test_a_file_of_layout_3_opens_and_keeps_the_chain_after(self) -> None:
        path = self.folder() / "kept.db"
        FileStore(path).close()
        with sqlite3.connect(path) as db:
            for table in CHAIN_TABLES:
                db.execute(f"DROP TABLE {table}")
            db.execute("PRAGMA user_version = 3")
        db.close()
        store = FileStore(path)
        self.assertIsNone(store.chain_kept())
        kept = kept_chain(10)
        store.keep_chain(kept)
        store.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        self.assertEqual(again.chain_kept(), kept)

    def test_a_chain_row_that_does_not_read_is_refused(self) -> None:
        path = self.folder() / "kept.db"
        store = FileStore(path)
        store.keep_chain(kept_chain(10))
        store.close()
        with sqlite3.connect(path) as db:
            db.execute("UPDATE chain_transactions SET tx = '{}'")
        db.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        with self.assertRaises(RefusedError):
            again.chain_kept()

    def test_a_block_row_of_the_wrong_type_or_a_header_not_80_bytes_is_refused(self) -> None:
        path = self.folder() / "kept.db"
        for change in (
            "UPDATE chain_blocks SET header = x'00'",
            "UPDATE chain_blocks SET header = 'text'",
            "UPDATE chain_blocks SET height = 'ten'",
            "UPDATE chain_blocks SET time = 1.5",
            "UPDATE chain_blocks SET best = 2",
            "UPDATE chain SET read = 'noon'",
        ):
            with self.subTest(change=change):
                store = FileStore(path)
                store.keep_chain(kept_chain(10, 11))
                store.close()
                with sqlite3.connect(path) as db:
                    db.execute(change)
                db.close()
                again = FileStore(path)
                with self.assertRaises(RefusedError):
                    again.chain_kept()
                again.keep_chain(kept_chain(10, 11))
                again.close()

    def test_a_chain_table_that_does_not_read_is_a_fuzz_error(self) -> None:
        path = self.folder() / "kept.db"
        store = FileStore(path)
        store.keep_chain(kept_chain(10))
        store.close()
        with sqlite3.connect(path) as db:
            db.execute("DROP TABLE chain_blocks")
        db.close()
        again = FileStore(path)
        self.addCleanup(again.close)
        with self.assertRaises(FuzzError):
            again.chain_kept()

    def test_a_closed_file_store_refuses_the_chain(self) -> None:
        store = FileStore(self.folder() / "kept.db")
        store.close()
        with self.assertRaises(RefusedError):
            store.chain_kept()
        with self.assertRaises(RefusedError):
            store.keep_chain(kept_chain(10))
