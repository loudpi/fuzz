"""FileStore, the kept mode's store in one sqlite3 file. It keeps events by
the same rules as MemoryStore, in tables indexed by id, by place, by kind
and key, by kind, key and d, and by the Bitcoin address an address record
names, and holds them, the refused table, the records set aside, the
marks and the last Follows given across a restart. It is a ChainStore
too: it holds what kept.chain keeps, the tip, the histories at it, the
proven transactions and their blocks, and writes again only what changed
since it last read or wrote them. Every method holds one lock over the one
connection, opened with check_same_thread=False, so the kept loop's thread
writes while a program's threads read."""

import json
import sqlite3
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from os import PathLike
from typing import cast

from . import _fuzz as fuzz
from . import keep
from .events import addressable, replaceable
from .events.deletion import DELETION
from .keep import Caps, Change, Event
from .memory import copied, ds, unique
from .model.chain import Transaction
from .model.values import (
    BitcoinAddress,
    Coordinate,
    FuzzError,
    Key,
    RefusedError,
    block_hash,
    sats,
    txid,
)
from .ports import Added, ChainKept, ChainTx, Filter, Follows, History, KeptBlock, Refused
from .wire import Output

# The follows table's column of extra filters, added to a file of layout 2.
EXTRA = "extra TEXT NOT NULL DEFAULT '[]'"
# The layout of the tables, as PRAGMA user_version holds it; 0 in a new file.
# A file of layout 2 or 3 is brought to 4 when opened: its follows row gains
# no extra filters, and it gains the chain tables, empty.
LAYOUT = 4
# What kept.chain keeps. The one row of chain: the genesis, the tip, the time
# of day of the last tip read that succeeded and of the last whole read. Each
# history at that tip by the address's script in hex, each proven
# transaction, both as the JSON chain_json writes, and each of their blocks.
CHAIN = (
    "CREATE TABLE chain (genesis TEXT, tip TEXT, read REAL, day REAL NOT NULL)",
    """CREATE TABLE chain_histories (address TEXT PRIMARY KEY, complete INTEGER NOT NULL,
    txs TEXT NOT NULL)""",
    "CREATE TABLE chain_transactions (txid TEXT PRIMARY KEY, tx TEXT NOT NULL)",
    """CREATE TABLE chain_blocks (hash TEXT PRIMARY KEY, height INTEGER, header BLOB,
    time INTEGER, best INTEGER)""",
)
TABLES = (
    # Each held event, n is the order stored, never reused, created its
    # created_at up to TOP, place set for an event of which only the newest
    # version at its place is held, address set for an address record, the
    # Bitcoin address it names.
    """CREATE TABLE held (n INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
    kind INTEGER NOT NULL, key TEXT NOT NULL, created INTEGER NOT NULL, place TEXT,
    address TEXT, event TEXT NOT NULL)""",
    "CREATE INDEX held_by ON held (kind, key, created)",
    "CREATE UNIQUE INDEX held_at ON held (place)",
    "CREATE INDEX held_named ON held (address, key) WHERE address IS NOT NULL",
    # The ids by kind, key and each value of their d tags.
    "CREATE TABLE ds (kind INTEGER, key TEXT, d TEXT, id TEXT, PRIMARY KEY (kind, key, d, id))",
    "CREATE INDEX ds_id ON ds (id)",
    # Each refused entry, n is the order recorded, created_at in decimal
    # text, as it may pass TOP; key and aside set for an address record set
    # aside, aside the event; whole 1 for an entry the whole store's cap made.
    """CREATE TABLE refused (n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL, place TEXT NOT NULL, key TEXT, aside TEXT,
    whole INTEGER NOT NULL)""",
    "CREATE INDEX refused_aside ON refused (key) WHERE aside IS NOT NULL",
    "CREATE INDEX refused_whole ON refused (n) WHERE whole",
    "CREATE TABLE marks (relay TEXT, item TEXT, at INTEGER, PRIMARY KEY (relay, item))",
    # The last Follows given, its keys, addresses, sets and extra filters as
    # JSON lists, each filter as NIP-01 writes it, in one row once one is given.
    "CREATE TABLE follows (keys TEXT NOT NULL, addresses TEXT NOT NULL, sets TEXT NOT NULL,"
    f" {EXTRA})",
)
# How many rows derived() reads at a time.
PAGE = 16
# A list of values as one parameter.
LISTED = "(SELECT value FROM json_each(?))"
# The largest sqlite3 INTEGER. An event dated past it is found by TOP and
# matched by its own created_at.
TOP = 2**63 - 1


class Rows:
    """FileStore's tables, as keep.Held reads them."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db
        # How many events are held, once counted; None after a rollback.
        self.size: int | None = None
        # For derived(): the Follows of the last scan, and for each keep.tier()
        # the n before which no such row is held not own() under it.
        self.scan: Follows | None = None
        self.cursors: dict[int, int] = {0: 0, 1: 0, 2: 0, 3: 0}
        # The ids of tier 1 under counted, once followed() read them.
        self.counted: Follows | None = None
        self.matched: set[str] = set()
        # lost_deletion() by key, once read.
        self.lost: dict[str, int] = {}

    def reset(self) -> None:
        """Forget what was counted, after a rollback."""
        self.size, self.scan, self.counted = None, None, None
        self.lost.clear()

    def read(self, sql: str, *given: object) -> list[Event]:
        return [json.loads(text) for (text,) in self.db.execute(sql, given)]

    def event(self, id: str) -> Event | None:
        return next(iter(self.read("SELECT event FROM held WHERE id = ?", id)), None)

    def at(self, place: str) -> Event | None:
        return next(iter(self.read("SELECT event FROM held WHERE place = ?", place)), None)

    def of(self, kind: int, key: str) -> list[Event]:
        return self.read("SELECT event FROM held WHERE kind = ? AND key = ? ORDER BY n", kind, key)

    def count(self, kind: int, key: str) -> int:
        found = self.db.execute("SELECT count(*) FROM held WHERE kind = ? AND key = ?", (kind, key))
        return int(found.fetchone()[0])

    def oldest(self, kind: int, key: str) -> Event:
        """Ranked from the events at the smallest created: when it is TOP,
        every event dated past TOP is among them."""
        found = self.read(
            "SELECT event FROM held WHERE kind = ? AND key = ? AND created ="
            " (SELECT min(created) FROM held WHERE kind = ? AND key = ?)",
            *(kind, key) * 2,
        )
        return keep.ranked(found)[-1]

    def holds(self, id: str) -> bool:
        return self.db.execute("SELECT 1 FROM held WHERE id = ?", (id,)).fetchone() is not None

    def keys_naming(self, address: str) -> set[str]:
        found = self.db.execute("SELECT DISTINCT key FROM held WHERE address = ?", (address,))
        return {key for (key,) in found}

    def refused(self, id: str) -> bool:
        # One refused for its size is read again: the limits may have risen.
        found = self.db.execute("SELECT 1 FROM refused WHERE id = ? AND NOT too_large", (id,))
        return found.fetchone() is not None

    def aside(self, key: str) -> list[Event]:
        return self.read(
            "SELECT aside FROM refused WHERE key = ? AND aside IS NOT NULL ORDER BY n", key
        )

    def total(self) -> int:
        if self.size is None:
            (self.size,) = self.db.execute("SELECT count(*) FROM held").fetchone()
        return self.size

    def lost_deletion(self, key: str) -> int:
        if key not in self.lost:
            rows = self.db.execute(
                "SELECT created_at FROM refused WHERE place = ?", (f"{DELETION}:{key}:",)
            )
            self.lost[key] = max((int(at) for (at,) in rows), default=-1)
        return self.lost[key]

    def followed(self, follows: Follows) -> int:
        if not follows.extra:
            return 0
        if follows != self.counted:
            sql, given = "SELECT event FROM held", []
            if all(f.kinds and f.authors for f in follows.extra):
                sql += f" WHERE kind IN {LISTED} AND key IN {LISTED}"
                kinds = {kind for f in follows.extra for kind in f.kinds}
                authors = {key for f in follows.extra for key in f.authors}
                given = [json.dumps(sorted(kinds)), json.dumps(sorted(authors))]
            rows = self.db.execute(sql, given)
            found = (json.loads(text) for (text,) in rows)
            self.matched = {
                e["id"] for e in found if not keep.own(e, follows) and keep.tier(e, follows) == 1
            }
            self.counted = follows
        return len(self.matched)

    def derived(self, follows: Follows, tier: int) -> Iterator[Event]:
        """From the cursor on, a few rows at a time, those keep.own() or of
        another tier left out after they are read. The cursor
        passes each row left out before the first one given, and once none
        is left the last row held, as n is never reused."""
        if follows != self.scan:
            self.scan, self.cursors = follows, {0: 0, 1: 0, 2: 0, 3: 0}
        if tier == 1 and not follows.extra:
            return
        spared = tier == 3
        among = "IN" if tier == 2 else "NOT IN"
        # A followed kind 5 is of tier 1.
        kinds = keep.OWNED if tier == 1 else keep.DECIDING
        where = (
            f"key NOT IN {LISTED} AND address IN {LISTED}"
            if spared
            else f"key NOT IN {LISTED} AND (address IS NULL OR address NOT IN {LISTED})"
            f" AND (place IS NULL OR place NOT IN {LISTED}) AND kind {among} {LISTED}"
        )
        given = [json.dumps(sorted(found)) for found in (follows.keys, follows.addresses)]
        if not spared:
            given.append(json.dumps(sorted(follows.sets)))
            given.append(json.dumps(sorted(kinds)))
        after = self.cursors[tier]
        moving = True
        while True:
            rows = self.db.execute(
                f"SELECT n, event FROM held WHERE n >= ? AND {where} ORDER BY n LIMIT {PAGE}",
                (after, *given),
            ).fetchall()
            if not rows:
                if moving:
                    (last,) = self.db.execute("SELECT coalesce(max(n), 0) FROM held").fetchone()
                    self.cursors[tier] = max(after, last + 1)
                return
            for n, text in rows:
                event = json.loads(text)
                if keep.own(event, follows) or keep.tier(event, follows) != tier:
                    if moving:
                        self.cursors[tier] = n + 1
                    continue
                if moving:
                    self.cursors[tier], moving = n, False
                yield event
            after = rows[-1][0] + 1

    def put(self, event: Event) -> None:
        id, kind, key = event["id"], event["kind"], event["pubkey"]
        self.db.execute("DELETE FROM refused WHERE id = ?", (id,))
        if kind == DELETION:
            self.lost.pop(key, None)
        single = kind == fuzz.ADDRESS_KIND or replaceable(kind) or addressable(kind)
        address = keep.named(event) if kind == fuzz.ADDRESS_KIND else None
        self.db.execute(
            "INSERT INTO held (id, kind, key, created, place, address, event)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                *(id, kind, key, min(event["created_at"], TOP)),
                *(keep.place(event) if single else None, address, json.dumps(event)),
            ),
        )
        if self.size is not None:
            self.size += 1
        self.db.executemany(
            "INSERT INTO ds VALUES (?, ?, ?, ?)", [(kind, key, d, id) for d in ds(event)]
        )
        if self.counted is not None and not keep.own(event, self.counted):
            if keep.tier(event, self.counted) == 1:
                self.matched.add(id)

    def take(self, id: str) -> None:
        gone = self.db.execute("DELETE FROM held WHERE id = ?", (id,)).rowcount
        if self.size is not None:
            self.size -= gone
        self.matched.discard(id)
        self.db.execute("DELETE FROM ds WHERE id = ?", (id,))

    def pool(self, filter: Filter) -> list[Event] | None:
        """The held events the filter can match, from an index, or None when
        no index answers it: by id, by kind, or by kind and author and, with
        a d tag, by d; each within since and until."""
        named = next((wanted for letter, wanted in filter.tags if letter == "d"), None)
        lists: list[Sequence[object]]
        if filter.ids:
            where, lists = f"id IN {LISTED}", [filter.ids]
        elif filter.kinds and filter.authors and named is not None:
            lists = [filter.kinds, filter.authors, named]
            where = (
                f"id IN (SELECT id FROM ds WHERE kind IN {LISTED} AND key IN {LISTED}"
                f" AND d IN {LISTED})"
            )
        elif filter.kinds and filter.authors:
            where, lists = f"kind IN {LISTED} AND key IN {LISTED}", [filter.kinds, filter.authors]
        elif filter.kinds:
            where, lists = f"kind IN {LISTED}", [filter.kinds]
        else:
            return None
        given: list[object] = [json.dumps(list(values)) for values in lists]
        for bound, test in ((filter.since, ">="), (filter.until, "<=")):
            if bound is not None:
                where += f" AND created {test} ?"
                given.append(min(bound, TOP))
        return self.read(f"SELECT event FROM held WHERE {where}", *given)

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

    def note(self, entry: Refused, cap: int, whole: bool = False) -> None:
        """Record entry anew, last, no record set aside, marked whole."""
        if self.holds(entry.id):
            return
        self.db.execute("DELETE FROM refused WHERE id = ?", (entry.id,))
        self.db.execute(
            "INSERT INTO refused (id, created_at, place, whole, too_large) VALUES (?, ?, ?, ?, ?)",
            (entry.id, str(entry.created_at), entry.place, whole, entry.too_large),
        )
        kind, key, _ = entry.place.split(":", 2)
        if int(kind) == DELETION:
            self.lost.pop(key, None)
        (count,) = self.db.execute("SELECT count(*) FROM refused").fetchone()
        if count > cap:
            # A forgotten kind 5 refuses nothing.
            self.lost.clear()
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
            self.note(entry, cap, change.whole)
        for event in change.aside:
            self.db.execute(
                "UPDATE refused SET key = ?, aside = ? WHERE id = ?",
                (event["pubkey"], json.dumps(event), event["id"]),
            )


class FileStore:
    """A ports.Store in one sqlite3 file at path, made when there is none,
    under caps. RefusedError for a file that is not a store of this layout,
    and for each call once closed."""

    def __init__(self, path: str | PathLike[str], caps: Caps | None = None) -> None:
        self.caps = Caps() if caps is None else caps
        self.follows = Follows()
        self.lock = threading.Lock()
        self.closed = False
        # What the chain tables hold, once read or written.
        self.chain: ChainKept | None = None
        self.db = sqlite3.connect(path, check_same_thread=False, autocommit=False)
        self.rows = Rows(self.db)
        try:
            self.made()
        except sqlite3.DatabaseError as error:
            self.db.close()
            raise RefusedError(f"a file that is not a sqlite3 store: {error}") from error
        except RefusedError:
            self.db.close()
            raise

    def made(self) -> None:
        """Make the tables in an empty file, or check the layout of a store."""
        with self.db:
            (layout,) = self.db.execute("PRAGMA user_version").fetchone()
            (tables,) = self.db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            if layout == 0 and tables:
                raise RefusedError("a sqlite3 file with tables of another program")
            if layout not in (0, 2, 3, LAYOUT):
                raise RefusedError(f"a store file of layout {layout}, not {LAYOUT}")
            if layout == 0:
                for sql in TABLES:
                    self.db.execute(sql)
            if layout == 2:
                self.db.execute(f"ALTER TABLE follows ADD COLUMN {EXTRA}")
            if layout != LAYOUT:
                for sql in CHAIN:
                    self.db.execute(sql)
                self.db.execute(f"PRAGMA user_version = {LAYOUT}")
            # A column with a default changes no layout: an older library
            # names the columns it writes.
            columns = [row[1] for row in self.db.execute("PRAGMA table_info(refused)")]
            if "too_large" not in columns:
                self.db.execute("ALTER TABLE refused ADD COLUMN too_large INTEGER DEFAULT 0")
            # For too_large(), which every read answered from the store asks.
            self.db.execute(
                "CREATE INDEX IF NOT EXISTS refused_large ON refused (n) WHERE too_large"
            )
            # For lost_deletion(). An index changes no layout.
            self.db.execute("CREATE INDEX IF NOT EXISTS refused_place ON refused (place)")
            for keys, addresses, sets, extra in self.db.execute(
                "SELECT keys, addresses, sets, extra FROM follows"
            ):
                self.follows = Follows(
                    frozenset(map(Key, json.loads(keys))),
                    frozenset(json.loads(addresses)),
                    frozenset(map(Coordinate, json.loads(sets))),
                    frozenset(map(read_filter, json.loads(extra))),
                )

    def open(self) -> sqlite3.Connection:
        """The connection, for a caller holding the lock."""
        if self.closed:
            raise RefusedError("a call to a closed store")
        return self.db

    def follow(self, follows: Follows) -> None:
        """Follow follows from now on, forgetting the refused sets and
        address records it follows that the last did not, and the events
        the whole store's cap took that it makes own()."""
        with self.lock:
            db = self.open()
            if follows == self.follows:
                return
            grows = keep.grows(self.follows, follows)
            with db:
                entries = db.execute(
                    "SELECT id, created_at, place, whole FROM refused"
                    + ("" if grows else " WHERE whole")
                )
                gone = [
                    id
                    for id, at, place, whole in entries
                    if (whole and keep.regained(Refused(id, int(at), place), follows))
                    or (grows and keep.opened(Refused(id, int(at), place), self.follows, follows))
                ]
                db.executemany("DELETE FROM refused WHERE id = ?", [(id,) for id in gone])
                db.execute("DELETE FROM follows")
                db.execute(
                    "INSERT INTO follows VALUES (?, ?, ?, ?)",
                    [
                        *(
                            json.dumps(sorted(found))
                            for found in (follows.keys, follows.addresses, follows.sets)
                        ),
                        json.dumps(sorted((f.as_json() for f in follows.extra), key=json.dumps)),
                    ],
                )
            self.rows.lost.clear()
            self.follows = follows

    def add(self, events: Sequence[Mapping[str, object]]) -> Added:
        kept: list[str] = []
        changes: list[Change] = []
        rows, cap = self.rows, self.caps.refused
        with self.lock:
            try:
                with self.open():
                    for given in events:
                        change = keep.decide(rows, copied(given), self.follows, self.caps)
                        rows.apply(change, cap)
                        changes.append(change)
                        kept += [e["id"] for e in change.add]
                        while (
                            evicted := keep.evict(rows, change.add, self.follows, self.caps)
                        ).remove:
                            rows.apply(evicted, cap)
                            changes.append(evicted)
                    held = [id for id in kept if rows.holds(id)]
            except BaseException:
                rows.reset()
                raise
            return Added(
                kept=unique(held),
                dropped=unique(id for c in changes for id in c.dropped),
                keys=unique(key for c in changes for key in c.keys),
                coordinates=unique(at for c in changes for at in c.coordinates),
                full=any(c.full for c in changes),
            )

    def refuse(self, refused: Sequence[Refused]) -> None:
        with self.lock, self.open():
            for entry in refused:
                self.rows.note(entry, self.caps.refused)

    def events(self, filters: Sequence[Filter]) -> tuple[Mapping[str, object], ...]:
        """The held events each filter matches, at most its limit of the
        newest, each once, newest first."""
        found: dict[str, Event] = {}
        with self.lock, self.open():
            for filter, matched in zip(filters, self.rows.select(filters), strict=True):
                for event in keep.ranked(matched)[: filter.limit]:
                    found[event["id"]] = event
        return tuple(keep.ranked(list(found.values())))

    def items(self, filters: Sequence[Filter]) -> tuple[tuple[str, int], ...]:
        """The id and created_at of each held event the filters match, and
        of each refused one they may match."""
        with self.lock, self.open():
            held = unique(
                (e["id"], e["created_at"]) for matched in self.rows.select(filters) for e in matched
            )
            entries = self.db.execute("SELECT id, created_at, place FROM refused ORDER BY n")
            refused = [Refused(id, int(at), place) for id, at, place in entries]
        found = [(r.id, r.created_at) for r in refused if any(keep.covers(f, r) for f in filters)]
        return (*held, *found)

    def too_large(self, filters: Sequence[Filter]) -> tuple[tuple[int, str], ...]:
        """The kind and author of each event refused as too large that a filter
        may match and no newer held version replaces."""
        with self.lock, self.open():
            entries = self.db.execute(
                "SELECT id, created_at, place FROM refused WHERE too_large"
            ).fetchall()
            refused = [Refused(id, int(at), place, True) for id, at, place in entries]
            return keep.too_large(filters, refused, self.rows.select)

    def marks(self, relay: str) -> Mapping[str, int]:
        with self.lock, self.open():
            rows = self.db.execute("SELECT item, at FROM marks WHERE relay = ?", (relay,))
            return dict(rows.fetchall())

    def mark(self, relay: str, followed: Sequence[str], at: int) -> None:
        """Mark each followed item caught up on relay at the local time at."""
        with self.lock, self.open():
            self.db.executemany(
                "INSERT INTO marks VALUES (?, ?, ?)"
                " ON CONFLICT (relay, item) DO UPDATE SET at = excluded.at",
                [(relay, item, at) for item in followed],
            )

    def chain_kept(self) -> ChainKept | None:
        """What keep_chain kept last; RefusedError for rows that do not read,
        FuzzError when the file cannot be read. Each column's type and each
        header's length are checked; a header is not checked to hash to its
        block, the chain server it was read from being trusted for it."""
        with self.lock:
            db = self.open()
            try:
                with db:
                    return self.read_chain(db)
            except sqlite3.Error as error:
                raise FuzzError(f"the store file did not give the chain: {error}") from error

    def read_chain(self, db: sqlite3.Connection) -> ChainKept | None:
        """chain_kept, under the lock."""
        row = db.execute("SELECT genesis, tip, read, day FROM chain").fetchone()
        if row is None:
            self.chain = None
            return None
        try:
            histories = {
                BitcoinAddress(bytes.fromhex(address)): History(
                    tuple(map(read_chain_tx, json.loads(txs))), bool(complete)
                )
                for address, complete, txs in db.execute(
                    "SELECT address, complete, txs FROM chain_histories"
                )
            }
            transactions = {
                txid(id): read_chain_tx(json.loads(found))
                for id, found in db.execute("SELECT txid, tx FROM chain_transactions")
            }
            blocks = {
                block_hash(hash): kept_block(*columns)
                for hash, *columns in db.execute(
                    "SELECT hash, height, header, time, best FROM chain_blocks"
                )
            }
            genesis, tip, read, day = row
            self.chain = ChainKept(
                None if genesis is None else block_hash(genesis),
                None if tip is None else block_hash(tip),
                None if read is None else seconds(read),
                seconds(day),
                histories,
                transactions,
                blocks,
            )
        except (ValueError, KeyError, TypeError, IndexError) as error:
            raise RefusedError(f"a chain row that does not read: {error}") from error
        return self.chain

    def keep_chain(self, kept: ChainKept) -> None:
        """Keep kept in place of what was kept, writing only the rows that
        changed since the last chain_kept or keep_chain; FuzzError when the
        file cannot be written."""
        with self.lock:
            db = self.open()
            before = self.chain
            try:
                with db:
                    if before is None:
                        for table in ("chain_histories", "chain_transactions", "chain_blocks"):
                            db.execute(f"DELETE FROM {table}")
                    db.execute("DELETE FROM chain")
                    db.execute(
                        "INSERT INTO chain VALUES (?, ?, ?, ?)",
                        (kept.genesis, kept.tip, kept.read, kept.day),
                    )
                    old = None if before is None else before.histories
                    rewrite(
                        db,
                        "chain_histories",
                        "address",
                        {bytes(a).hex(): h for a, h in kept.histories.items()},
                        None if old is None else {bytes(a).hex(): h for a, h in old.items()},
                        lambda h: (h.complete, json.dumps([chain_json(t) for t in h.transactions])),
                    )
                    rewrite(
                        db,
                        "chain_transactions",
                        "txid",
                        kept.transactions,
                        None if before is None else before.transactions,
                        lambda t: (json.dumps(chain_json(t)),),
                    )
                    rewrite(
                        db,
                        "chain_blocks",
                        "hash",
                        kept.blocks,
                        None if before is None else before.blocks,
                        lambda b: (b.height, b.header, b.time, b.best),
                    )
            except sqlite3.Error as error:
                raise FuzzError(f"the store file did not keep the chain: {error}") from error
            self.chain = kept

    def close(self) -> None:
        with self.lock:
            self.closed = True
            self.db.close()


def rewrite[K: str, T](
    db: sqlite3.Connection,
    table: str,
    key: str,
    rows: Mapping[K, T],
    before: Mapping[K, T] | None,
    columns: Callable[[T], tuple[object, ...]],
) -> None:
    """In table, whose first column is key, delete each row before held
    that rows does not, and write each of rows that before did not hold as
    it is: its key, then its columns."""
    old: Mapping[K, T] = {} if before is None else before
    db.executemany(f"DELETE FROM {table} WHERE {key} = ?", [(k,) for k in old if k not in rows])
    changed = [
        (k, *columns(value))
        for k, value in rows.items()
        if k not in old or (old[k] is not value and old[k] != value)
    ]
    if changed:
        marks = ", ".join("?" * len(changed[0]))
        db.executemany(f"INSERT OR REPLACE INTO {table} VALUES ({marks})", changed)


def chain_json(tx: ChainTx) -> dict[str, object]:
    """A ChainTx as JSON: its txid, each output and spent output as its
    script in hex and its sats, its block, height and time."""
    found = tx.transaction
    return {
        "txid": found.txid,
        "outputs": [[o.script.hex(), o.sats] for o in found.outputs],
        "spends": [[o.script.hex(), o.sats] for o in found.spends],
        "block": tx.block,
        "height": tx.height,
        "time": tx.time,
    }


def read_chain_tx(found: Mapping[str, object]) -> ChainTx:
    """The ChainTx of the JSON chain_json writes; RefusedError, or a
    ValueError, KeyError or TypeError, when it does not read."""

    def outputs(name: str) -> tuple[Output, ...]:
        rows = cast(list[list[object]], found[name])
        return tuple(Output(bytes.fromhex(str(script)), sats(number(n))) for script, n in rows)

    block, height, time = found["block"], found["height"], found["time"]
    return ChainTx(
        Transaction(txid(str(found["txid"])), outputs("outputs"), outputs("spends")),
        None if block is None else block_hash(str(block)),
        None if height is None else number(height),
        None if time is None else number(time),
    )


def number(found: object) -> int:
    if type(found) is not int:
        raise TypeError(f"{found!r} is not a whole number")
    return found


def seconds(found: object) -> float:
    if type(found) is not float:
        raise TypeError(f"{found!r} is not seconds")
    return found


def kept_block(height: object, header: object, time: object, best: object) -> KeptBlock:
    """The KeptBlock of a chain_blocks row; TypeError or ValueError when a
    column is of another type, or the header is not 80 bytes long."""
    if header is not None and (not isinstance(header, bytes) or len(header) != 80):
        raise ValueError(f"{header!r} is not an 80 byte header")
    if best not in (None, 0, 1) or type(best) is float:
        raise ValueError(f"{best!r} is not whether a block is on the best chain")
    return KeptBlock(
        None if height is None else number(height),
        header,
        None if time is None else number(time),
        None if best is None else bool(best),
    )


def read_filter(found: Mapping[str, object]) -> Filter:
    """A filter from the JSON Filter.as_json writes."""
    tags = tuple(
        (name[1:], tuple(cast(list[str], values)))
        for name, values in found.items()
        if name.startswith("#")
    )
    return Filter(
        kinds=tuple(cast(list[int], found["kinds"])),
        authors=tuple(map(Key, cast(list[str], found.get("authors", [])))),
        tags=tags,
        ids=tuple(cast(list[str], found.get("ids", []))),
        since=cast(int | None, found.get("since")),
        until=cast(int | None, found.get("until")),
        limit=cast(int | None, found.get("limit")),
    )
