"""MemoryStore, the kept mode's store in memory. It holds its events in
dicts, indexed by place and by kind and key, and loses them at exit. Every
method holds one lock, so the kept loop's thread writes while a program's
threads read."""

import threading
from collections.abc import Iterable, Mapping, Sequence

from . import _fuzz as fuzz
from . import keep
from .events import addressable, replaceable
from .keep import Caps, Change, Event
from .ports import Added, Filter, Follows, Refused


class Tables:
    """MemoryStore's dicts, as keep.Held reads them."""

    def __init__(self) -> None:
        # Each held event by id, in the order stored.
        self.held: dict[str, Event] = {}
        self.places: dict[str, str] = {}
        self.by: dict[tuple[int, str], dict[str, None]] = {}
        # Each refused entry by id, in the order recorded.
        self.refusals: dict[str, Refused] = {}

    def event(self, id: str) -> Event | None:
        return self.held.get(id)

    def at(self, place: str) -> Event | None:
        id = self.places.get(place)
        return None if id is None else self.held[id]

    def of(self, kind: int, key: str) -> list[Event]:
        return [self.held[id] for id in self.by.get((kind, key), {})]

    def refused(self, id: str) -> bool:
        return id in self.refusals

    def put(self, event: Event) -> None:
        id, kind = event["id"], event["kind"]
        self.refusals.pop(id, None)
        self.held[id] = event
        if kind == fuzz.ADDRESS_KIND or replaceable(kind) or addressable(kind):
            self.places[keep.place(event)] = id
        self.by.setdefault((kind, event["pubkey"]), {})[id] = None

    def take(self, id: str) -> None:
        event = self.held.pop(id, None)
        if event is None:
            return
        if self.places.get(keep.place(event)) == id:
            del self.places[keep.place(event)]
        self.by[event["kind"], event["pubkey"]].pop(id, None)

    def note(self, entry: Refused, cap: int) -> None:
        if entry.id in self.held:
            return
        self.refusals.pop(entry.id, None)
        self.refusals[entry.id] = entry
        while len(self.refusals) > cap:
            del self.refusals[next(iter(self.refusals))]

    def apply(self, change: Change, cap: int) -> None:
        for id in change.remove:
            self.take(id)
        for event in change.add:
            self.put(event)
        for entry in change.refuse:
            self.note(entry, cap)


class MemoryStore:
    """A ports.Store in memory, under caps."""

    def __init__(self, caps: Caps | None = None) -> None:
        self.caps = Caps() if caps is None else caps
        self.follows = Follows()
        self.tables = Tables()
        self.marked: dict[str, dict[str, int]] = {}
        self.lock = threading.Lock()

    def follow(self, follows: Follows) -> None:
        with self.lock:
            self.follows = follows

    def add(self, events: Sequence[Mapping[str, object]]) -> Added:
        kept: list[str] = []
        changes: list[Change] = []
        with self.lock:
            tables, cap = self.tables, self.caps.refused
            for given in events:
                change = keep.decide(tables, dict(given), self.follows, self.caps)
                tables.apply(change, cap)
                changes.append(change)
                kept += [e["id"] for e in change.add]
            return Added(
                kept=unique(id for id in kept if id in tables.held),
                dropped=unique(id for c in changes for id in c.dropped),
                keys=unique(key for c in changes for key in c.keys),
                coordinates=unique(at for c in changes for at in c.coordinates),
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
            for filter in filters:
                matched = [e for e in self.tables.held.values() if keep.matches(filter, e)]
                for event in keep.ranked(matched)[: filter.limit]:
                    found[event["id"]] = event
        return tuple(keep.ranked(list(found.values())))

    def items(self, filters: Sequence[Filter]) -> tuple[tuple[str, int], ...]:
        """The id and created_at of each held event the filters match, and
        of each refused one they may match."""
        with self.lock:
            held = [
                (e["id"], e["created_at"])
                for e in self.tables.held.values()
                if any(keep.matches(f, e) for f in filters)
            ]
            refused = [
                (r.id, r.created_at)
                for r in self.tables.refusals.values()
                if any(keep.covers(f, r) for f in filters)
            ]
        return (*held, *refused)

    def marks(self, relay: str) -> Mapping[str, int]:
        with self.lock:
            return dict(self.marked.get(relay, {}))

    def mark(self, relay: str, followed: Sequence[str], at: int) -> None:
        """Mark each followed item caught up on relay at the local time at."""
        with self.lock:
            self.marked.setdefault(relay, {}).update(dict.fromkeys(followed, at))

    def close(self) -> None:
        """Nothing to close: the events go at exit."""


def unique[T](found: Iterable[T]) -> tuple[T, ...]:
    return tuple(dict.fromkeys(found))
