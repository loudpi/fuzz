"""FileStore, the kept mode's store in one sqlite3 file. It keeps events by
the same rules as MemoryStore, in tables indexed by id, by place, by kind
and key, and by kind, key and d, and holds them, the refused table and the
marks across a restart. Every method holds one lock over the one
connection, opened with check_same_thread=False, so the kept loop's thread
writes while a program's threads read. Follows are held in memory: the kept
mode gives them again at each start."""

import json
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from os import PathLike

from . import _fuzz as fuzz
from . import keep
from .events import addressable, replaceable
from .keep import Caps, Change, Event
from .memory import copied, ds, unique
from .model.values import RefusedError
from .ports import Added, Filter, Follows, Refused

# The layout of the tables, as PRAGMA user_version holds it; 0 in a new file.
LAYOUT = 1
TABLES = (
    # Each held event, n the order stored, place set for an event of which
    # only the newest version at its place is held.
    """CREATE TABLE held (n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
    kind INTEGER NOT NULL, key TEXT NOT NULL, place TEXT, event TEXT NOT NULL)""",
    "CREATE INDEX held_by ON held (kind, key)",
    "CREATE INDEX held_at ON held (place)",
    # The ids by kind, key and each value of their d tags.
    "CREATE TABLE ds (kind INTEGER, key TEXT, d TEXT, id TEXT, PRIMARY KEY (kind, key, d, id))",
    "CREATE INDEX ds_id ON ds (id)",
    # Each refused entry, n the order recorded.
    """CREATE TABLE refused (n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL, place TEXT NOT NULL)""",
    "CREATE TABLE marks (relay TEXT, item TEXT, at INTEGER, PRIMARY KEY (relay, item))",
)
# A list of values as one parameter.
LISTED = "(SELECT value FROM json_each(?))"


class Rows:
    """FileStore's tables, as keep.Held reads them."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db

    def read(self, sql: str, *given: object) -> list[Event]:
        return [json.loads(text) for (text,) in self.db.execute(sql, given)]

    def event(self, id: str) -> Event | None:
        return next(iter(self.read("SELECT event FROM held WHERE id = ?", id)), None)

    def at(self, place: str) -> Event | None:
        return next(iter(self.read("SELECT event FROM held WHERE place = ?", place)), None)

    def of(self, kind: int, key: str) -> list[Event]:
        return self.read("SELECT event FROM held WHERE kind = ? AND key = ? ORDER BY n", kind, key)

    def refused(self, id: str) -> bool:
        return self.db.execute("SELECT 1 FROM refused WHERE id = ?", (id,)).fetchone() is not None

    def put(self, event: Event) -> None:
        id, kind, key = event["id"], event["kind"], event["pubkey"]
        self.db.execute("DELETE FROM refused WHERE id = ?", (id,))
        single = kind == fuzz.ADDRESS_KIND or replaceable(kind) or addressable(kind)
        self.db.execute(
            "INSERT INTO held (id, kind, key, place, event) VALUES (?, ?, ?, ?, ?)",
            (id, kind, key, keep.place(event) if single else None, json.dumps(event)),
        )
        self.db.executemany(
            "INSERT INTO ds VALUES (?, ?, ?, ?)", [(kind, key, d, id) for d in ds(event)]
        )

    def take(self, id: str) -> None:
        self.db.execute("DELETE FROM held WHERE id = ?", (id,))
        self.db.execute("DELETE FROM ds WHERE id = ?", (id,))

    def pool(self, filter: Filter) -> list[Event] | None:
        """The held events the filter can match, from an index, or None when
        no index answers it: by id, or by kind and author and, with a d
        tag, by d."""
        lists: list[Sequence[object]]
        if filter.ids:
            sql, lists = f"SELECT event FROM held WHERE id IN {LISTED}", [filter.ids]
        elif filter.kinds and filter.authors:
            lists = [filter.kinds, filter.authors]
            sql = f"SELECT event FROM held WHERE kind IN {LISTED} AND key IN {LISTED}"
            named = next((wanted for letter, wanted in filter.tags if letter == "d"), None)
            if named is not None:
                lists.append(named)
                sql = (
                    f"SELECT event FROM held WHERE id IN (SELECT id FROM ds WHERE kind IN {LISTED}"
                    f" AND key IN {LISTED} AND d IN {LISTED})"
                )
        else:
            return None
        return self.read(sql, *(json.dumps(list(values)) for values in lists))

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
            for (text,) in self.db.execute("SELECT event FROM held ORDER BY n"):
                event = json.loads(text)
                for n in rest:
                    if keep.matches(filters[n], event):
                        found[n].append(event)
        return found

    def note(self, entry: Refused, cap: int) -> None:
        if self.event(entry.id) is not None:
            return
        self.db.execute("DELETE FROM refused WHERE id = ?", (entry.id,))
        self.db.execute(
            "INSERT INTO refused (id, created_at, place) VALUES (?, ?, ?)",
            (entry.id, entry.created_at, entry.place),
        )
        (count,) = self.db.execute("SELECT count(*) FROM refused").fetchone()
        if count > cap:
            self.db.execute(
                "DELETE FROM refused WHERE n IN (SELECT n FROM refused ORDER BY n LIMIT ?)",
                (count - cap,),
            )

    def apply(self, change: Change, cap: int) -> None:
        for id in change.remove:
            self.take(id)
        for event in change.add:
            self.put(event)
        for entry in change.refuse:
            self.note(entry, cap)


class FileStore:
    """A ports.Store in one sqlite3 file at path, made when there is none,
    under caps."""

    def __init__(self, path: str | PathLike[str], caps: Caps | None = None) -> None:
        self.caps = Caps() if caps is None else caps
        self.follows = Follows()
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, autocommit=False)
        self.rows = Rows(self.db)
        with self.db:
            (layout,) = self.db.execute("PRAGMA user_version").fetchone()
            if layout == 0:
                for sql in TABLES:
                    self.db.execute(sql)
                self.db.execute(f"PRAGMA user_version = {LAYOUT}")
        if layout not in (0, LAYOUT):
            self.db.close()
            raise RefusedError(f"a store file of layout {layout}, not {LAYOUT}")

    def follow(self, follows: Follows) -> None:
        with self.lock:
            self.follows = follows

    def add(self, events: Sequence[Mapping[str, object]]) -> Added:
        kept: list[str] = []
        changes: list[Change] = []
        with self.lock, self.db:
            rows, cap = self.rows, self.caps.refused
            for given in events:
                change = keep.decide(rows, copied(given), self.follows, self.caps)
                rows.apply(change, cap)
                changes.append(change)
                kept += [e["id"] for e in change.add]
            return Added(
                kept=unique(id for id in kept if rows.event(id) is not None),
                dropped=unique(id for c in changes for id in c.dropped),
                keys=unique(key for c in changes for key in c.keys),
                coordinates=unique(at for c in changes for at in c.coordinates),
            )

    def refuse(self, refused: Sequence[Refused]) -> None:
        with self.lock, self.db:
            for entry in refused:
                self.rows.note(entry, self.caps.refused)

    def events(self, filters: Sequence[Filter]) -> tuple[Mapping[str, object], ...]:
        """The held events each filter matches, at most its limit of the
        newest, each once, newest first."""
        found: dict[str, Event] = {}
        with self.lock, self.db:
            for filter, matched in zip(filters, self.rows.select(filters), strict=True):
                for event in keep.ranked(matched)[: filter.limit]:
                    found[event["id"]] = event
        return tuple(keep.ranked(list(found.values())))

    def items(self, filters: Sequence[Filter]) -> tuple[tuple[str, int], ...]:
        """The id and created_at of each held event the filters match, and
        of each refused one they may match."""
        with self.lock, self.db:
            held = unique(
                (e["id"], e["created_at"]) for matched in self.rows.select(filters) for e in matched
            )
            entries = self.db.execute("SELECT id, created_at, place FROM refused ORDER BY n")
            refused = [Refused(*row) for row in entries]
        found = [(r.id, r.created_at) for r in refused if any(keep.covers(f, r) for f in filters)]
        return (*held, *found)

    def marks(self, relay: str) -> Mapping[str, int]:
        with self.lock, self.db:
            rows = self.db.execute("SELECT item, at FROM marks WHERE relay = ?", (relay,))
            return dict(rows.fetchall())

    def mark(self, relay: str, followed: Sequence[str], at: int) -> None:
        """Mark each followed item caught up on relay at the local time at."""
        with self.lock, self.db:
            self.db.executemany(
                "INSERT INTO marks VALUES (?, ?, ?)"
                " ON CONFLICT (relay, item) DO UPDATE SET at = excluded.at",
                [(relay, item, at) for item in followed],
            )

    def close(self) -> None:
        with self.lock:
            self.db.close()
