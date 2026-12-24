"""MemoryStore, the kept mode's store in memory. It holds its events in
dicts, indexed by place, by kind and key, by kind, key and d, and by the
Bitcoin address an address record names, and loses them at exit. Every
method holds one lock, so the kept loop's thread writes while a program's
threads read. It holds a copy of each event added and answers with
copies."""

import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Any

from . import _fuzz as fuzz
from . import keep
from .events import addressable, replaceable
from .events.deletion import DELETION
from .events.tags import values
from .keep import Caps, Change, Event
from .ports import Added, Filter, Follows, Refused


class Tables:
    """MemoryStore's dicts, as keep.Held reads them."""

    def __init__(self) -> None:
        # Each held event by id, in the order stored.
        self.held: dict[str, Event] = {}
        self.places: dict[str, str] = {}
        self.by: dict[tuple[int, str], dict[str, None]] = {}
        # The ids by kind, key and each value of their d tags.
        self.tagged: dict[tuple[int, str, str], dict[str, None]] = {}
        # The ids of the address records naming each Bitcoin address.
        self.records: dict[str, dict[str, None]] = {}
        # Each refused entry by id, in the order recorded.
        self.refusals: dict[str, Refused] = {}
        # The ids of those refused for size.
        self.large: dict[str, None] = {}
        # The address records set aside by key, each with a refused entry.
        self.asides: dict[str, dict[str, Event]] = {}
        # The ids of the refused entries the whole store's cap made.
        self.whole: dict[str, None] = {}
        # The created_at of each refused kind 5, by key and id.
        self.deletions: dict[str, dict[str, int]] = {}
        # The ids held not own() under scan, in the order stored, by
        # keep.tier().
        self.scan: Follows | None = None
        self.queues: tuple[dict[str, None], ...] = ({}, {}, {}, {})

    def event(self, id: str) -> Event | None:
        return self.held.get(id)

    def at(self, place: str) -> Event | None:
        id = self.places.get(place)
        return None if id is None else self.held[id]

    def of(self, kind: int, key: str) -> list[Event]:
        return [self.held[id] for id in self.by.get((kind, key), {})]

    def count(self, kind: int, key: str) -> int:
        return len(self.by.get((kind, key), {}))

    def oldest(self, kind: int, key: str) -> Event:
        return keep.ranked(self.of(kind, key))[-1]

    def keys_naming(self, address: str) -> set[str]:
        return {self.held[id]["pubkey"] for id in self.records.get(address, {})}

    def refused(self, id: str) -> bool:
        # One refused for its size is read again: the limits may have risen.
        return id in self.refusals and not self.refusals[id].too_large

    def aside(self, key: str) -> list[Event]:
        return list(self.asides.get(key, {}).values())

    def total(self) -> int:
        return len(self.held)

    def lost_deletion(self, key: str) -> int:
        return max(self.deletions.get(key, {}).values(), default=-1)

    def followed(self, follows: Follows) -> int:
        self.sort(follows)
        return len(self.queues[1])

    def derived(self, follows: Follows, tier: int) -> Iterator[Event]:
        self.sort(follows)
        return (self.held[id] for id in self.queues[tier])

    def sort(self, follows: Follows) -> None:
        if follows != self.scan:
            self.scan, self.queues = follows, ({}, {}, {}, {})
            for event in self.held.values():
                self.queue(event)

    def queue(self, event: Event) -> None:
        if self.scan is not None and not keep.own(event, self.scan):
            self.queues[keep.tier(event, self.scan)][event["id"]] = None

    def put(self, event: Event) -> None:
        id, kind, key = event["id"], event["kind"], event["pubkey"]
        self.forget(id)
        self.held[id] = event
        if kind == fuzz.ADDRESS_KIND or replaceable(kind) or addressable(kind):
            self.places[keep.place(event)] = id
        self.by.setdefault((kind, key), {})[id] = None
        for d in ds(event):
            self.tagged.setdefault((kind, key, d), {})[id] = None
        if kind == fuzz.ADDRESS_KIND:
            self.records.setdefault(keep.named(event), {})[id] = None
        self.queue(event)

    def take(self, id: str) -> None:
        event = self.held.pop(id, None)
        if event is None:
            return
        if self.places.get(keep.place(event)) == id:
            del self.places[keep.place(event)]
        kind, key = event["kind"], event["pubkey"]
        drop(self.by, (kind, key), id)
        for d in ds(event):
            drop(self.tagged, (kind, key, d), id)
        if kind == fuzz.ADDRESS_KIND:
            drop(self.records, keep.named(event), id)
        for queue in self.queues:
            queue.pop(id, None)

    def pool(self, filter: Filter) -> list[Event] | None:
        """The held events the filter can match, from an index, or None when
        no index answers it: by id, or by kind and author and, with a d
        tag, by d."""
        if filter.ids:
            ids: Iterable[str] = filter.ids
        elif filter.kinds and filter.authors:
            pairs = [(kind, key) for kind in filter.kinds for key in filter.authors]
            named = next((wanted for letter, wanted in filter.tags if letter == "d"), None)
            if named is None:
                ids = [id for pair in pairs for id in self.by.get(pair, {})]
            else:
                ids = [id for k, a in pairs for d in named for id in self.tagged.get((k, a, d), {})]
        else:
            return None
        return [self.held[id] for id in dict.fromkeys(ids) if id in self.held]

    def select(self, filters: Sequence[Filter]) -> list[list[Event]]:
        """The held events each filter matches: from an index where one
        answers it, and one pass over the store for all the rest."""
        found: list[list[Event]] = []
        rest: list[int] = []
        for n, filter in enumerate(filters):
            pool = self.pool(filter)
            if pool is None:
                rest.append(n)
                pool = []
            found.append([e for e in pool if keep.matches(filter, e)])
        if rest:
            for event in self.held.values():
                for n in rest:
                    if keep.matches(filters[n], event):
                        found[n].append(event)
        return found

    def note(self, entry: Refused, cap: int, whole: bool = False) -> None:
        """Record entry anew, last, no record set aside, marked whole."""
        if entry.id in self.held:
            return
        self.forget(entry.id)
        self.refusals[entry.id] = entry
        if entry.too_large:
            self.large[entry.id] = None
        kind, key, _ = entry.place.split(":", 2)
        if int(kind) == DELETION:
            self.deletions.setdefault(key, {})[entry.id] = entry.created_at
        if whole:
            self.whole[entry.id] = None
        while len(self.refusals) > cap:
            self.forget(next(iter(self.refusals)))

    def forget(self, id: str) -> None:
        """Take id out of the refused table and the records set aside."""
        entry = self.refusals.pop(id, None)
        self.whole.pop(id, None)
        self.large.pop(id, None)
        if entry is not None:
            key = entry.place.split(":", 2)[1]
            drop(self.asides, key, id)
            self.deletions.get(key, {}).pop(id, None)

    def apply(self, change: Change, cap: int) -> None:
        for id in change.remove:
            self.take(id)
        for event in change.add:
            self.put(event)
        for entry in change.refuse:
            self.note(entry, cap, change.whole)
        for event in change.aside:
            if event["id"] in self.refusals:
                self.asides.setdefault(event["pubkey"], {})[event["id"]] = event


class MemoryStore:
    """A ports.Store in memory, under caps."""

    def __init__(self, caps: Caps | None = None) -> None:
        self.caps = Caps() if caps is None else caps
        self.follows = Follows()
        self.tables = Tables()
        self.marked: dict[str, dict[str, int]] = {}
        self.lock = threading.Lock()

    def follow(self, follows: Follows) -> None:
        """Follow follows from now on, forgetting the refused sets and
        address records it follows that the last did not, and the events
        the whole store's cap took that it makes own()."""
        with self.lock:
            tables = self.tables
            if follows == self.follows:
                return
            gone = [id for id in tables.whole if keep.regained(tables.refusals[id], follows)]
            if keep.grows(self.follows, follows):
                gone += [
                    r.id for r in tables.refusals.values() if keep.opened(r, self.follows, follows)
                ]
            for id in gone:
                tables.forget(id)
            self.follows = follows

    def add(self, events: Sequence[Mapping[str, object]]) -> Added:
        kept: list[str] = []
        changes: list[Change] = []
        with self.lock:
            tables, cap = self.tables, self.caps.refused
            for given in events:
                change = keep.decide(tables, copied(given), self.follows, self.caps)
                tables.apply(change, cap)
                changes.append(change)
                kept += [e["id"] for e in change.add]
                while (evicted := keep.evict(tables, change.add, self.follows, self.caps)).remove:
                    tables.apply(evicted, cap)
                    changes.append(evicted)
            return Added(
                kept=unique(id for id in kept if id in tables.held),
                dropped=unique(id for c in changes for id in c.dropped),
                keys=unique(key for c in changes for key in c.keys),
                coordinates=unique(at for c in changes for at in c.coordinates),
                full=any(c.full for c in changes),
            )

    def refuse(self, refused: Sequence[Refused]) -> None:
        with self.lock:
            for entry in refused:
                self.tables.note(entry, self.caps.refused)

    def events(self, filters: Sequence[Filter]) -> tuple[Mapping[str, object], ...]:
        """The held events each filter matches, at most its limit of the
        newest, each once, newest first."""
        found: dict[str, Event] = {}
        with self.lock:
            for filter, matched in zip(filters, self.tables.select(filters), strict=True):
                for event in keep.ranked(matched)[: filter.limit]:
                    found[event["id"]] = event
            return tuple(copied(event) for event in keep.ranked(list(found.values())))

    def items(self, filters: Sequence[Filter]) -> tuple[tuple[str, int], ...]:
        """The id and created_at of each held event the filters match, and
        of each refused one they may match."""
        with self.lock:
            held = unique(
                (e["id"], e["created_at"])
                for matched in self.tables.select(filters)
                for e in matched
            )
            refused = [
                (r.id, r.created_at)
                for r in self.tables.refusals.values()
                if any(keep.covers(f, r) for f in filters)
            ]
        return (*held, *refused)

    def too_large(self, filters: Sequence[Filter]) -> tuple[tuple[int, str], ...]:
        """The kind and author of each event refused as too large that a filter
        may match and no newer held version replaces."""
        with self.lock:
            refused = [self.tables.refusals[id] for id in self.tables.large]
            return keep.too_large(filters, refused, self.tables.select)

    def marks(self, relay: str) -> Mapping[str, int]:
        with self.lock:
            return dict(self.marked.get(relay, {}))

    def mark(self, relay: str, followed: Sequence[str], at: int) -> None:
        """Mark each followed item caught up on relay at the local time at."""
        with self.lock:
            self.marked.setdefault(relay, {}).update(dict.fromkeys(followed, at))

    def close(self) -> None:
        """Nothing to close: the events go at exit."""


def ds(event: Event) -> tuple[str, ...]:
    """The values of the event's d tags, each once."""
    return unique(values(event["tags"], "d"))


def drop[T, V](index: dict[T, dict[str, V]], at: T, id: str) -> None:
    """Take id out of index[at], and drop at once it holds no id."""
    ids = index.get(at, {})
    ids.pop(id, None)
    if not ids:
        index.pop(at, None)


def copied(event: Mapping[str, Any]) -> Event:
    """The event with tag lists of its own."""
    return {**event, "tags": [list(tag) for tag in event["tags"]]}


def unique[T](found: Iterable[T]) -> tuple[T, ...]:
    return tuple(dict.fromkeys(found))
