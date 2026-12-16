"""The keep rules and MemoryStore: the newest version per coordinate, every
kind 5 kept, each cap, the whole store filled, the ids negentropy is given,
and the marks. A store takes events already checked, so these events carry
only the fields a store reads and no signature."""

import hashlib
import threading
import time
import unittest
from collections.abc import Mapping

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz.keep import Caps, Event
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.values import Coordinate, Key
from loudpi.fuzz.ports import Added, Filter, Follows, Refused, Store

P, Q = Key("a" * 64), Key("b" * 64)
X, Y, Z = "bc1qxxxx", "bc1qyyyy", "bc1qzzzz"
RELAY = "wss://relay.example"
ADDR, PUB, PROOF = fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND
SET, DELETION, RELAY_LIST = 30003, 5, 10002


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


def ids(store: Store, *filters: Filter) -> set[object]:
    return {e["id"] for e in store.events(filters or (Filter(kinds=()),))}


class Newest(unittest.TestCase):
    def test_the_newest_version_per_coordinate_stays_and_a_tie_goes_to_the_lowest_id(self) -> None:
        store = MemoryStore()
        old = publication(P, "f" * 64, 1)
        ties = sorted((publication(P, "f" * 64, 2, salt=s) for s in "xy"), key=lambda e: e["id"])
        store.add([ties[1], old, ties[0]])
        self.assertEqual(ids(store), {ties[0]["id"]})
        found = set(store.items([Filter(kinds=(PUB,), authors=(P,))]))
        self.assertEqual(found, {(str(e["id"]), int(str(e["created_at"]))) for e in (old, *ties)})

    def test_an_older_version_after_a_newer_one_is_refused(self) -> None:
        store = MemoryStore()
        new, old = publication(P, "f" * 64, 2), publication(P, "f" * 64, 1)
        self.assertEqual(store.add([new]).kept, (new["id"],))
        self.assertEqual(store.add([old]), Added())
        self.assertEqual(ids(store), {new["id"]})

    def test_one_relay_list_per_author(self) -> None:
        store = MemoryStore()
        lists = [event(RELAY_LIST, P, at, ("r", RELAY)) for at in (1, 3, 2)]
        store.add(lists)
        self.assertEqual(ids(store), {lists[1]["id"]})

    def test_an_event_held_again_is_not_kept_twice(self) -> None:
        store = MemoryStore()
        one = publication(P, "f" * 64)
        store.add([one])
        self.assertEqual(store.add([one]), Added())


class Deletions(unittest.TestCase):
    def test_every_kind_5_stays_and_hides_nothing_the_store_holds(self) -> None:
        store = MemoryStore()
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
        store = MemoryStore(Caps(deletions=2))
        held = publication(P, "f" * 64)
        naming = event(DELETION, P, 1, ("e", str(held["id"])))
        free = event(DELETION, P, 2, ("e", "0" * 64))
        late = event(DELETION, P, 3, ("e", "1" * 64))
        store.add([held, naming, free])
        added = store.add([late])
        self.assertEqual(added.dropped, (free["id"],))
        self.assertEqual(added.keys, (P,))
        self.assertEqual(ids(store), {held["id"], naming["id"], late["id"]})

    def test_over_its_cap_a_kind_5_is_dropped_when_every_one_names_a_held_event(self) -> None:
        store = MemoryStore(Caps(deletions=1))
        held = publication(P, "f" * 64)
        naming = event(DELETION, P, 1, ("a", f"{PUB}:{P}:{'f' * 64}"))
        late = event(DELETION, P, 2, ("e", "1" * 64))
        store.add([held, naming])
        self.assertEqual(store.add([late]).dropped, (late["id"],))
        self.assertEqual(ids(store), {held["id"], naming["id"]})


class Capped(unittest.TestCase):
    def test_over_the_publication_cap_the_newest_coordinates_stay_and_one_is_named(self) -> None:
        store = MemoryStore(Caps(publications=2))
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
        store = MemoryStore(Caps(proofs=1))
        old, new = (event(PROOF, Q, at, ("d", c * 64)) for c, at in (("a", 1), ("b", 2)))
        store.add([old, new])
        self.assertEqual(ids(store), {new["id"]})

    def test_only_followed_sets_are_kept(self) -> None:
        store = MemoryStore()
        store.follow(Follows(sets=frozenset({Coordinate(f"{SET}:{P}:mine")})))
        mine, other = (event(SET, P, 1, ("d", d)) for d in ("mine", "other"))
        store.add([mine, other])
        self.assertEqual(ids(store), {mine["id"]})

    def test_a_key_with_three_addresses_is_kept_with_two(self) -> None:
        store = MemoryStore()
        records = [record(P, a) for a in (X, Y, Z)]
        added = store.add(records)
        self.assertEqual(added.dropped, (records[2]["id"],))
        self.assertEqual((added.keys, added.coordinates), ((), ()))
        self.assertEqual(ids(store), {records[0]["id"], records[1]["id"]})

    def test_a_record_naming_a_followed_address_is_kept_beyond_two_addresses(self) -> None:
        store = MemoryStore()
        store.follow(Follows(addresses=frozenset({Z})))
        records = [record(P, a) for a in (X, Y, Z)]
        self.assertEqual(store.add(records).dropped, ())

    def test_the_newest_record_per_key_and_address_stays(self) -> None:
        store = MemoryStore()
        old, new = record(P, X, 1), record(P, X.upper(), 2)
        store.add([old, new])
        self.assertEqual(ids(store), {new["id"]})

    def test_the_refused_table_forgets_the_oldest_recorded_first(self) -> None:
        store = MemoryStore(Caps(refused=2))
        entries = [Refused(c * 64, at, f"1:{P}:") for c, at in (("a", 5), ("b", 1), ("c", 3))]
        store.refuse(entries)
        found = {id for id, _ in store.items([Filter(kinds=(1,))])}
        self.assertEqual(found, {"b" * 64, "c" * 64})


class Items(unittest.TestCase):
    def test_items_hold_kept_capped_refused_and_superseded_ids_of_the_filters(self) -> None:
        store = MemoryStore(Caps(publications=1))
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

    def test_events_match_filters_as_nip01_reads_them_newest_first_within_a_limit(self) -> None:
        store = MemoryStore()
        found = [publication(P, c * 64, at) for c, at in (("a", 1), ("b", 3), ("c", 2))]
        store.add([*found, record(P, X)])
        answer = store.events([Filter(kinds=(PUB,), authors=(P,), limit=2)])
        self.assertEqual([e["id"] for e in answer], [found[1]["id"], found[2]["id"]])
        by_i = Filter(kinds=(ADDR,), tags=(("i", ("bitcoin:address:" + X,)),))
        self.assertEqual(len(store.events([by_i])), 1)
        self.assertEqual(store.events([Filter(kinds=(PUB,), since=2, until=2)])[0], found[2])


class Marks(unittest.TestCase):
    def test_marks_are_kept_per_relay_and_item(self) -> None:
        store = MemoryStore()
        store.mark(RELAY, [f"{P}:publisher", "i:x"], 100)
        store.mark("wss://other.example", ["i:x"], 50)
        store.mark(RELAY, ["i:x"], 120)
        self.assertEqual(store.marks(RELAY), {f"{P}:publisher": 100, "i:x": 120})
        self.assertEqual(store.marks("wss://other.example"), {"i:x": 50})
        self.assertEqual(store.marks("wss://none.example"), {})

    def test_an_event_dated_a_year_ahead_leaves_the_mark_at_the_local_clock(self) -> None:
        store = MemoryStore()
        now = int(time.time())
        store.mark(RELAY, [f"{P}:publisher"], now)
        store.add([publication(P, "a" * 64, now + 365 * 86400)])
        self.assertEqual(store.marks(RELAY), {f"{P}:publisher": now})


class Threads(unittest.TestCase):
    def test_a_store_written_on_one_thread_is_read_on_another(self) -> None:
        store = MemoryStore()
        one = publication(P, "a" * 64)
        writer = threading.Thread(target=store.add, args=([one],))
        writer.start()
        writer.join()
        found: list[tuple[Mapping[str, object], ...]] = []
        reader = threading.Thread(target=lambda: found.append(store.events([Filter(kinds=())])))
        reader.start()
        reader.join()
        self.assertEqual(found, [(one,)])
        store.close()
