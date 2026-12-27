"""fuzz.Kept: the kept mode beside a fuzz.Client. It follows on relays what
Client.read would read of the keys and sets a program names, keeps it in a
Store, and answers through the same ports, so a program's reads do not
change. It holds no Signer and no Wallet.

- On each read relay it follows the filters a read of its publishers,
  patrons and sets asks, built by the same functions: step 2's, the address
  records naming each publisher's Bitcoin addresses, and each set's items a
  level at a time. Then step 5's: the records naming each Bitcoin address
  the publishers' histories and the patrons' proven transactions pay, and
  the publications and kind 5s of those records' keys. It follows the
  relay lists (NIP-65) of step 2's keys on the read relays, and each key's
  step 2 items on its first MAX_OUTBOX write relays.
- Beside them it follows the filters the program names, the library
  choosing no kind of its own: kinds, a filter for each kind of the keys
  of step 2, and filters, each naming its kinds and authors and reading by
  no id, time or limit. They come after the Fuzz filters on each read
  relay, so a REQ budget leaves them out first. A filter with no tag is
  split into an item per author, a tagged one into an item per value of
  its first tag, all its authors in each; an item of one author, a key of
  step 2, goes to that key's write relays with its step 2 items, so a
  tagged filter of several authors goes to none. Their events are kept
  whether Fuzz reads them or not, as the program's own (keep, Caps.extra).
- Step 5 is capped: Caps.paid addresses per publisher or patron, those its
  newest transactions pay, mempool first, and Caps.paid_keys keys per
  address, those whose records are oldest. The rest are not followed, and
  a read asks them live. A patron's transactions are read newest proof
  first until Caps.paid addresses are found.
- What it follows is worked out again from the store and the chain server
  each second, on a thread of its own, fuzz-kept-follow, when the store
  took an event, follow() or unfollow() was called, or chain_every seconds
  passed. It reads only the address records, patron proofs and sets of
  the store, and checks each event once. kept.chain (kept_chain) keeps the
  tip, each publisher's history and each followed patron's proven
  transactions current, and step 5 reads them from there. The kept loop
  (adapters.kept) follows the relays.
- kept.relays answers each filter asked of the read relays from the store
  for its values followed on every relay asked, within each one's REQ
  budget, and live through the client's Relays for the rest. A value is
  followed when its kinds are followed for its authors with the same tags,
  or for each of its authors with no tags at all. A value by an outbox key
  asked that is not a key of step 2, whose relay list is not followed, is
  read live. When one is answered from the store, each relay
  asked that is not caught up is missed, and so is each write relay of an
  outbox key asked that is not caught up or has one of the key's items
  over its REQ budget, and every relay asked when the store held the
  filter's limit or the cap. A write relay follows only its key's own step
  2 items and the items of the filters named of that key alone, where a
  live read asks it every filter. The keys and coordinates a store cap dropped events of
  that a filter answered from the store covers are named in the answer,
  at most _DROPPED coordinates for each key and kind, the key and kind
  past that.
- kept.relays sends live, and an event a relay accepted goes into the
  store at once when a filter followed on the read relays matches it, and
  Fuzz reads it, it is a relay list or a filter the program names matches
  it.
- Once stopped, it follows nothing: kept.relays reads and sends live and
  stores nothing.
- kept.client is a fuzz.Client of the client's settings with kept.relays
  and kept.chain in its slots. Once stopped, kept.chain asks the client's
  chain server. When the store is a ChainStore, as a FileStore is,
  kept.chain keeps what it reads there too, so a kept mode started again
  on it answers kept.client's chain reads from it at once, the chain
  server down or not, while the file's tip is under kept_chain.STALE
  seconds old; a file of another chain is not answered from.
- lag() says how far behind it is, from the kept loop's status, kept.chain
  and the store's caps, without waiting on the network.
"""

import logging
import math
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from string import ascii_letters
from types import TracebackType
from typing import Self, cast

from . import _fuzz as fuzz
from . import keep, relay_lists
from .adapters import _reqs
from .adapters.kept import Loop, Status, no_running_loop
from .adapters.relays import MAX_OUTBOX
from .client import Client, item_filters, left, owners, records_naming, step_two
from .events.nip01 import problem
from .events.tags import values
from .keep import Caps
from .kept_chain import ChainLag, KeptChain
from .memory import MemoryStore, unique
from .model import terms
from .model.events import DELETION_REQUEST, SET, AddressRecord, NostrSet, SignedEvent, held
from .model.values import (
    BitcoinAddress,
    BitcoinNetwork,
    Coordinate,
    Key,
    RefusedError,
    address_text,
    coordinate,
    key,
    parts_of,
    script_type,
)
from .model.view import View, view
from .network import GENESIS, OWN_BLOCKS, other_chain, relay_url
from .ports import (
    CAP,
    Added,
    ChainStore,
    ChainTx,
    Filter,
    Follows,
    Outcome,
    Refused,
    RelayAnswer,
    RelayReport,
    Store,
)

logger = logging.getLogger(__name__)

_EVERY = 1.0
# Seconds an update's chain reads may take.
_WAIT = 10.0
# Coordinates a store cap dropped noted for each key and kind; past it, the
# key and kind are noted.
_DROPPED = 100
# The kinds that change what is followed.
_SHAPING = frozenset((fuzz.ADDRESS_KIND, fuzz.PATRON_PROOF_KIND, SET))
# The largest Nostr kind.
_KIND = 65535


class _Recorded:
    """A Store that counts the adds that kept an event, and notes each key
    and kind, and each coordinate, its caps dropped events of: at most
    _DROPPED coordinates of a key and kind, then the key and kind. It notes
    full from an add that found the store full, until a follow() names
    fewer keys or sets than the last, or extra filters that leave out an
    event one of the last's matches."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.lock = threading.Lock()
        self.adds = 0
        self.full = False
        self.follows = Follows()
        self.keys: dict[tuple[Key, int], None] = {}
        self.coordinates: dict[Coordinate, None] = {}
        self.counts: dict[tuple[Key, int], int] = {}

    def add(self, events: Sequence[Mapping[str, object]]) -> Added:
        added = self.store.add(events)
        with self.lock:
            self.adds += bool(added.kept)
            self.full = self.full or added.full
            self.keys.update(dict.fromkeys(added.keys))
            for at in added.coordinates:
                kind, k, _ = parts_of(at)
                count = self.counts.get((k, kind), 0)
                if at in self.coordinates:
                    continue
                if count >= _DROPPED:
                    self.keys[k, kind] = None
                    continue
                self.coordinates[at] = None
                self.counts[k, kind] = count + 1
        return added

    def capped(self) -> tuple[tuple[tuple[Key, int], ...], tuple[Coordinate, ...]]:
        with self.lock:
            return tuple(self.keys), tuple(self.coordinates)

    def follow(self, follows: Follows) -> None:
        """Clear full before the store follows follows, so an add that
        finds the store full under follows stays noted."""
        with self.lock:
            before, self.follows = self.follows, follows
            fewer = before.keys - follows.keys, before.sets - follows.sets
            if any(fewer) or _narrower(before.extra, follows.extra):
                self.full = False
        self.store.follow(follows)

    def extra(self, event: Mapping[str, object]) -> bool:
        """A filter the program names, as the last follow() gave them, matches the event."""
        with self.lock:
            follows = self.follows
        return keep.extra(dict(event), follows)

    def refuse(self, refused: Sequence[Refused]) -> None:
        self.store.refuse(refused)

    def events(self, filters: Sequence[Filter]) -> tuple[Mapping[str, object], ...]:
        return self.store.events(filters)

    def items(self, filters: Sequence[Filter]) -> tuple[tuple[str, int], ...]:
        return self.store.items(filters)

    def too_large(self, filters: Sequence[Filter]) -> tuple[tuple[int, str], ...]:
        return self.store.too_large(filters)

    def marks(self, relay: str) -> Mapping[str, int]:
        return self.store.marks(relay)

    def mark(self, relay: str, followed: Sequence[str], at: int) -> None:
        self.store.mark(relay, followed, at)

    def close(self) -> None:
        self.store.close()


@dataclass(frozen=True, slots=True)
class RelayLag:
    """How far one relay followed is behind: whether it is connected, one of
    the read relays (else an outbox relay) and caught up; behind, the
    seconds since it was last caught up, 0.0 while it is, inf when it never
    was; whether its last catch-up used NIP-77; unfollowed, its items over
    its REQ budget, read live; unsure, each item and second whose events
    paging could not read whole; and error, its last error, such as a
    connect that failed, the reason of a REQ it closed, a NOTICE it sent or
    no EOSE in time, with error_at, the local time it came, both kept once
    it is caught up again. While it is not caught up, an error_at later
    than behind seconds ago came since it was last caught up; while it is,
    error came before, or is a NOTICE."""

    relay: str
    connected: bool
    read: bool
    caught_up: bool
    behind: float
    negentropy: bool
    unfollowed: int
    unsure: tuple[tuple[str, int], ...]
    error: str | None = None
    error_at: float | None = None


@dataclass(frozen=True, slots=True)
class Lag:
    """How far the kept mode is behind: each relay followed, the chain,
    each key and kind a store cap dropped events of that a filter followed
    may match, whether the store dropped an event as it held only the events
    of the keys and sets the program names, the largest behind of the read
    relays, and how many outbox relays are not caught up."""

    relays: tuple[RelayLag, ...]
    chain: ChainLag
    capped: tuple[tuple[Key, int], ...]
    full: bool
    read_relays_behind: float
    outbox_not_caught_up: int


def _relay_lag(url: str, status: Status | None, read: bool, now: float) -> RelayLag:
    if status is None:
        return RelayLag(url, False, read, False, math.inf, False, 0, ())
    if status.caught_up:
        behind = 0.0
    else:
        behind = math.inf if status.last is None else max(0.0, now - status.last)
    return RelayLag(
        url,
        status.connected,
        read,
        status.caught_up,
        behind,
        status.negentropy,
        status.unfollowed,
        status.unsure,
        status.error,
        status.error_at,
    )


def _units(item: Filter) -> frozenset[str]:
    """What an item asks, one name per kind, its since, until and limit left
    out; none for an item of any kind or with ids, which nothing follows."""
    if not item.kinds or item.ids:
        return frozenset()
    bare = replace(item, since=None, until=None, limit=None)
    return frozenset(_reqs.name(replace(bare, kinds=(kind,))) for kind in item.kinds)


type _Tags = Mapping[str, frozenset[str]]


def _scopes(filters: Iterable[Filter]) -> dict[tuple[int, Key], list[_Tags]]:
    """The tags each filter asks, by each kind and author it names."""
    found: dict[tuple[int, Key], list[_Tags]] = {}
    for filter in filters:
        tags = {letter: frozenset(wanted) for letter, wanted in filter.tags}
        for kind in filter.kinds:
            for author in filter.authors:
                found.setdefault((kind, author), []).append(tags)
    return found


def _narrower(before: Iterable[Filter], after: Iterable[Filter]) -> bool:
    """after, filters each naming kinds and authors as before's do, leaves
    out an event one of before's may match: some kind and author of before
    has no filter of after asking, of each tag letter it names, only values
    before's filter asks too."""
    wider = _scopes(after)

    def covered(tags: _Tags, by: _Tags) -> bool:
        return all(letter in tags and tags[letter] <= wanted for letter, wanted in by.items())

    return any(
        not any(covered(tags, by) for by in wider.get(scope, ()))
        for scope, each in _scopes(before).items()
        for tags in each
    )


@dataclass(frozen=True, slots=True)
class _Followed:
    """What the kept mode follows: the filters on each relay, the names of
    the items they hold on each relay, as the kept loop names them, the
    units each item holds, the write relays of each key of step 2, the
    names of each such key's own step 2 items, and the keys of step 2,
    whose relay lists are followed."""

    filters: Mapping[str, tuple[Filter, ...]]
    names: Mapping[str, frozenset[str]]
    units: Mapping[str, frozenset[str]]
    outboxes: Mapping[Key, tuple[str, ...]]
    own: Mapping[Key, frozenset[str]]
    keys: frozenset[Key] = frozenset()

    def held(self, url: str, status: Status | None) -> frozenset[str]:
        """The units followed on the relay, its items over its REQ budget
        left out."""
        out = frozenset() if status is None else status.left
        names = self.names.get(url, frozenset()) - out
        return frozenset[str]().union(*(self.units[name] for name in names))


def _followed(
    on: Mapping[str, Sequence[Filter]],
    outboxes: Mapping[Key, tuple[str, ...]],
    own: Mapping[Key, frozenset[str]],
    keys: Iterable[Key] = (),
) -> _Followed:
    names: dict[str, frozenset[str]] = {}
    held: dict[str, frozenset[str]] = {}
    for url, filters in on.items():
        found = {_reqs.name(item): item for item in _reqs.items(filters)}
        names[url] = frozenset(found)
        held.update((name, _units(item)) for name, item in found.items())
    each = {url: tuple(f) for url, f in on.items()}
    return _Followed(each, names, held, dict(outboxes), dict(own), frozenset(keys))


def _named(
    publishers: Iterable[str], patrons: Iterable[str], sets: Iterable[str]
) -> tuple[list[Key], list[Key], list[Coordinate]]:
    """The keys and coordinates given; RefusedError for one string given as a list."""
    for name, given in (("publishers", publishers), ("patrons", patrons), ("sets", sets)):
        if isinstance(given, str):
            raise RefusedError(f"{name} is a list, not one string")
    return [key(t) for t in publishers], [key(t) for t in patrons], [coordinate(t) for t in sets]


def _kinds(given: Iterable[int]) -> list[int]:
    """The kinds given; RefusedError for one string, or a kind that is not a
    whole number from 0 to 65535."""
    if isinstance(given, str):
        raise RefusedError("kinds is a list, not one string")
    found = list(given)
    for kind in found:
        if type(kind) is not int or not 0 <= kind <= _KIND:
            raise RefusedError(f"a kind is a whole number from 0 to {_KIND}, not {kind!r}")
    return found


def _tags(tags: object) -> None:
    """RefusedError unless tags is a tuple of pairs, each an ASCII letter,
    none twice, and a tuple of at least one string."""
    if not isinstance(tags, tuple):
        raise RefusedError("a filter followed holds its tags in a tuple")
    letters: set[object] = set()
    for pair in tags:
        letter, wanted = pair if isinstance(pair, tuple) and len(pair) == 2 else (None, None)
        if not isinstance(letter, str) or len(letter) != 1 or letter not in ascii_letters:
            raise RefusedError(f"a filter followed names each tag by one letter, not {letter!r}")
        if letter in letters:
            raise RefusedError(f"a filter followed names tag {letter!r} once")
        letters.add(letter)
        if not isinstance(wanted, tuple) or not wanted:
            raise RefusedError(f"a filter followed holds tag {letter!r}'s values in a tuple")
        if not all(isinstance(value, str) for value in wanted):
            raise RefusedError(f"a filter followed names tag {letter!r}'s values as strings")


def _filters(given: Iterable[Filter]) -> list[Filter]:
    """The filters given, each author checked; RefusedError for one Filter
    or one string, for anything not a Filter, or one that names no kind or
    no author, or reads by id, time or limit, holds its kinds, authors or
    tags in anything but a tuple, or names a tag by anything but an ASCII
    letter, twice, or with no value."""
    if isinstance(given, (Filter, str)):
        raise RefusedError("filters is a list, not one Filter or string")
    found = []
    for filter in given:
        if not isinstance(filter, Filter):
            raise RefusedError(f"a filter followed is a fuzz.Filter, not {type(filter).__name__}")
        if not isinstance(filter.kinds, tuple) or not isinstance(filter.authors, tuple):
            raise RefusedError("a filter followed holds its kinds and authors in tuples")
        _kinds(filter.kinds)
        if not filter.kinds or not filter.authors:
            raise RefusedError("a filter followed names its kinds and its authors")
        times = (filter.since, filter.until, filter.limit)
        if filter.ids or any(number is not None for number in times):
            raise RefusedError("a filter followed reads by no id, since, until or limit")
        _tags(filter.tags)
        found.append(replace(filter, authors=tuple(key(k) for k in filter.authors)))
    return found


def _store_text(address: BitcoinAddress, chain: BitcoinNetwork) -> str:
    """An address as ports.Follows names it, bech32 in lower case."""
    found = address_text(address, chain)
    return found.lower() if found.lower().startswith(keep.BECH32) else found


class Kept:
    """The kept mode of client, following the publishers, patrons and sets
    named, and beside them kinds of each of their keys and of each set's
    key, and filters. store, a MemoryStore under caps by default, keeps
    what it follows under its own caps; a store that is a ChainStore, as a
    FileStore is, keeps kept.chain's reads too. caps bound step 5.
    chain_every is the seconds between reads of the chain's tip."""

    def __init__(
        self,
        client: Client,
        *,
        publishers: Iterable[str] = (),
        patrons: Iterable[str] = (),
        sets: Iterable[str] = (),
        kinds: Iterable[int] = (),
        filters: Iterable[Filter] = (),
        store: Store | None = None,
        caps: Caps | None = None,
        chain_every: float = 30.0,
    ) -> None:
        self._base = client
        self._caps = Caps() if caps is None else caps
        self._store = _Recorded(MemoryStore(self._caps) if store is None else store)
        self._lock = threading.Lock()
        self._updating = threading.Lock()
        self._publishers: dict[Key, None] = {}
        self._patrons: dict[Key, None] = {}
        self._sets: dict[Coordinate, None] = {}
        self._kinds: dict[int, None] = {}
        self._filters: dict[Filter, None] = {}
        self._dirty = True
        self.follow(publishers=publishers, patrons=patrons, sets=sets, kinds=kinds, filters=filters)
        self._read_relays = tuple(relay_url(url) or url for url in client.read_relays)
        self._followed = _followed({}, {}, {})
        self._seen = -1
        # Each stored event checked, by id.
        self._checked: dict[str, SignedEvent | None] = {}
        self._loop = Loop(
            self._store, client.chain, loopback=client.loopback, extra=self._store.extra
        )
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._started = self._stopped = False
        file = store if isinstance(store, ChainStore) else None
        self.chain = KeptChain(
            client.chain_server,
            chain_every,
            file=file,
            genesis=GENESIS[client.chain],
            own=(OWN_BLOCKS[client.chain][1], other_chain(client.chain))
            if client.chain in OWN_BLOCKS
            else None,
        )
        self.relays = KeptRelays(self)
        self.client = Client(
            chain=client.chain,
            chain_server=self.chain,
            read_relays=client.read_relays,
            write_relays=client.write_relays,
            live=client.live,
            loopback=client.loopback,
            user_agent=client.user_agent,
            relays=self.relays,
            blossom_servers=client.blossom_servers,
            blobs=client.blobs,
        )
        # kept.chain checks its server's own block, so a kept file answers
        # while that server is down.
        self.client.own_block_checked = True

    def follow(
        self,
        *,
        publishers: Iterable[str] = (),
        patrons: Iterable[str] = (),
        sets: Iterable[str] = (),
        kinds: Iterable[int] = (),
        filters: Iterable[Filter] = (),
    ) -> None:
        """Follow more keys, sets, kinds of each key and filters, from the
        next update on."""
        found = _named(publishers, patrons, sets)
        extra = _kinds(kinds), _filters(filters)
        with self._lock:
            self._publishers.update(dict.fromkeys(found[0]))
            self._patrons.update(dict.fromkeys(found[1]))
            self._sets.update(dict.fromkeys(found[2]))
            self._kinds.update(dict.fromkeys(extra[0]))
            self._filters.update(dict.fromkeys(extra[1]))
            self._dirty = True

    def unfollow(
        self,
        *,
        publishers: Iterable[str] = (),
        patrons: Iterable[str] = (),
        sets: Iterable[str] = (),
        kinds: Iterable[int] = (),
        filters: Iterable[Filter] = (),
    ) -> None:
        """Stop following keys, sets, kinds of each key and filters, from
        the next update on."""
        found = _named(publishers, patrons, sets)
        extra = _kinds(kinds), _filters(filters)
        with self._lock:
            for k in found[0]:
                self._publishers.pop(k, None)
            for k in found[1]:
                self._patrons.pop(k, None)
            for at in found[2]:
                self._sets.pop(at, None)
            for kind in extra[0]:
                self._kinds.pop(kind, None)
            for filter in extra[1]:
                self._filters.pop(filter, None)
            self._dirty = True

    def start(self, timeout: float = 30.0) -> None:
        """Start following, and return once the read relays are caught up
        with what is followed, or at the timeout. RefusedError when the chain
        server serves another chain, or for a second start; FuzzError when
        the chain server cannot be read, and it can start again. Once the
        kept loop runs, a start that fails stops it.

        On a store that kept kept.chain's reads of the client's chain, the
        genesis the file kept stands in for the server's until an update
        reads it: a start with the chain server down succeeds, and
        kept.client answers from the file, with nothing missed while its
        tip is under kept_chain.STALE seconds old. When the server's genesis
        is read during the start and is another, the start fails with
        RefusedError; when it is read later, the file's chain is dropped and
        each read of kept.client refuses the server."""
        no_running_loop("start")
        with self._lock:
            if self._started or self._stopped:
                raise RefusedError("a Kept starts once")
            self._started = True
        until = time.monotonic() + timeout
        try:
            self.client.check_genesis(left(until))
        except BaseException:
            with self._lock:
                self._started = False
            raise
        with self._lock:
            if self._stopped:
                raise RefusedError("a Kept stopped does not start")
            self._loop.start()
        try:
            while left(until) > 0:
                if not self._update(left(until)) and self.caught_up():
                    break
                time.sleep(0.1)
            self.client.check_genesis(left(until))
        except BaseException:
            self.stop()
            raise
        self._thread = threading.Thread(target=self._poll, name="fuzz-kept-follow", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Follow nothing, stop the update thread and the kept loop, then
        close the store."""
        no_running_loop("stop")
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            self._followed = _followed({}, {}, {})
        self._stopping.set()
        if self._thread is not None:
            self._thread.join()
        self._loop.stop()
        self.chain.close()
        self._store.close()

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.stop()

    def caught_up(self) -> bool:
        """Whether each read relay followed is caught up."""
        statuses = {found.relay: found for found in self._loop.status()}
        with self._lock:
            urls = [url for url in self._read_relays if url in self._followed.filters]
        return all(url in statuses and statuses[url].caught_up for url in urls)

    def followed_on(self, relay: str) -> frozenset[str]:
        """The names of the items followed on relay, as store.marks(relay)
        names those caught up: one with no mark there was never caught up.
        Empty for a relay not followed."""
        with self._lock:
            return self._followed.names.get(relay, frozenset())

    def lag(self) -> Lag:
        """How far behind it is, read without waiting on the network; once
        stopped, nothing, since every read is live."""
        statuses = {found.relay: found for found in self._loop.status()}
        with self._lock:
            if self._stopped:
                return Lag((), ChainLag(None, 0.0, ()), (), False, 0.0, 0)
            urls = list(self._followed.filters)
            on = [f for filters in self._followed.filters.values() for f in filters]
        now = time.time()
        relays = tuple(
            _relay_lag(url, statuses.get(url), url in self._read_relays, now) for url in urls
        )
        keys, at = self._store.capped()
        noted = unique([*keys, *((k, kind) for kind, k, _ in map(parts_of, at))])
        capped = tuple((k, kind) for k, kind in noted if any(_covers(f, kind, k) for f in on))
        return Lag(
            relays,
            self.chain.lag(),
            capped,
            self._store.full,
            max((found.behind for found in relays if found.read), default=0.0),
            sum(not found.caught_up for found in relays if not found.read),
        )

    def _poll(self) -> None:
        while not self._stopping.wait(_EVERY):
            try:
                self._update(_WAIT)
            except Exception:
                logger.exception("kept: an update of what is followed failed")

    def _update(self, timeout: float = _WAIT) -> bool:
        """Work out again what to follow, when the store took an event, the
        keys or sets named changed, or chain_every seconds passed; whether
        what is followed changed."""
        with self._updating:
            until = time.monotonic() + timeout
            with self._lock:
                adds = self._store.adds
                due = self.chain.due()
                if self._stopped or not (self._dirty or due or adds != self._seen):
                    return False
                self._dirty, self._seen = False, adds
                asked = list(self._publishers), list(self._patrons), list(self._sets)
                extra = list(self._kinds), list(self._filters)
            found, follows = self._wanted(*asked, *extra, until)
            self._store.follow(follows)
            with self._lock:
                if self._stopped:
                    return False
                before, self._followed = self._followed, found
                for url in before.filters.keys() - found.filters.keys():
                    self._loop.follow(url, ())
                for url, filters in found.filters.items():
                    if before.filters.get(url) != filters:
                        self._loop.follow(url, filters)
            return found != before

    def _wanted(
        self,
        publishers: list[Key],
        patrons: list[Key],
        sets: list[Coordinate],
        kinds: list[int],
        filters: list[Filter],
        until: float,
    ) -> tuple[_Followed, Follows]:
        """What to follow on each relay, and the store's Follows."""
        chain = self._base.chain
        checked: dict[str, SignedEvent | None] = {}
        two = step_two(publishers, patrons, sets)
        keys = owners(publishers, patrons, sets)
        extra = [Filter(kinds=(kind,), authors=tuple(keys)) for kind in kinds] if keys else []
        extra += filters
        lists = [Filter(kinds=(relay_lists.RELAY_LIST,), authors=tuple(keys))] if keys else []
        seen = self._signed(two, checked)
        named = {
            r.bitcoin_address for r in seen if isinstance(r, AddressRecord) and r.key in publishers
        }
        three = records_naming(named, chain)
        seen += self._signed(three, checked)
        items: list[Coordinate] = []
        level = seen
        while True:
            new = [
                item
                for found in level
                if isinstance(found, NostrSet)
                for item in found.items
                if item not in sets and item not in items
            ]
            if not new:
                break
            items += dict.fromkeys(new)
            level = self._signed(item_filters(dict.fromkeys(new)), checked)
            seen += level
        paid = self._paid(view(chain, seen, (), None), publishers, patrons, named, until)
        five = records_naming(paid, chain)
        derived = self._paid_keys(five, checked)
        self._checked = checked
        if derived:
            published = (fuzz.PUBLICATION_KIND, DELETION_REQUEST)
            five.append(Filter(kinds=published, authors=tuple(sorted(derived))))
        read = [*two, *lists, *three, *item_filters(items), *five, *extra]
        on: dict[str, list[Filter]] = {url: read for url in self._read_relays if read}
        write = relay_lists.outboxes(cast(Iterable[dict[str, object]], self._store.events(lists)))
        outboxes = {k: write[k][:MAX_OUTBOX] for k in keys if k in write}
        own: dict[Key, frozenset[str]] = {}
        for k, urls in outboxes.items():
            mine = [item for item in _reqs.items([*two, *extra]) if item.authors == (k,)]
            own[k] = frozenset(_reqs.name(item) for item in mine)
            for url in urls:
                if url not in self._read_relays:
                    on.setdefault(url, []).extend(mine)
        addresses = frozenset(_store_text(a, chain) for a in (*named, *paid))
        follows = Follows(frozenset(keys), addresses, frozenset([*sets, *items]), frozenset(extra))
        return _followed(on, outboxes, own, keys), follows

    def _held(
        self, raw: Mapping[str, object], checked: dict[str, SignedEvent | None]
    ) -> SignedEvent | None:
        """held of a stored event, checked once while it stays stored."""
        id = str(raw["id"])
        if id not in checked:
            known = id in self._checked
            checked[id] = self._checked[id] if known else held(raw, self._base.chain)
        return checked[id]

    def _signed(
        self, filters: Sequence[Filter], checked: dict[str, SignedEvent | None]
    ) -> list[SignedEvent]:
        """The stored events of the kinds that change what is followed."""
        shaping = []
        for filter in filters:
            kinds = tuple(kind for kind in filter.kinds if kind in _SHAPING)
            shaping += [replace(filter, kinds=kinds)] if kinds else []
        if not shaping:
            return []
        found = (self._held(raw, checked) for raw in self._store.events(shaping))
        return [e for e in found if e is not None]

    def _paid(
        self,
        seen: View,
        publishers: list[Key],
        patrons: list[Key],
        named: set[BitcoinAddress],
        until: float,
    ) -> list[BitcoinAddress]:
        """The Bitcoin addresses other than named that the publishers'
        histories and the patrons' proven transactions pay, at most
        Caps.paid for each key, those its newest transactions pay. kept.chain
        is brought up for them first."""
        found = (terms.bitcoin_address_of(seen, k) for k in publishers)
        followed = list(dict.fromkeys(a for a in found if a is not None))
        proofs = sorted(seen.patron_proofs, key=lambda proof: -proof.created_at)
        proofs = [proof for proof in proofs if proof.key in patrons]
        self.chain.update(followed, [proof.txid for proof in proofs], until)
        paid: dict[BitcoinAddress, None] = {}
        for address in followed:
            history = self.chain.kept_history(address)
            txs = sorted(() if history is None else history.transactions, key=_age)
            paid.update(dict.fromkeys(_pays(txs, named)[: self._caps.paid]))
        for k in patrons:
            mine: tuple[BitcoinAddress, ...] = ()
            for proof in (p for p in proofs if p.key == k):
                if len(mine) >= self._caps.paid:
                    break
                tx = self.chain.kept_transaction(proof.txid)
                mine = unique([*mine, *_pays([] if tx is None else [tx], named)])
            paid.update(dict.fromkeys(mine[: self._caps.paid]))
        return list(paid)

    def _paid_keys(
        self, five: Sequence[Filter], checked: dict[str, SignedEvent | None]
    ) -> set[Key]:
        """The keys of the records naming each paid address, at most
        Caps.paid_keys each, those whose records are oldest."""
        texts = set(five[0].tags[0][1]) if five else set()
        each: dict[str, dict[Key, None]] = {}
        for raw in reversed(self._store.events(five) if five else ()):
            if not keep.names_asked(raw, five, self._base.chain):
                continue
            found = self._held(raw, checked)
            if not isinstance(found, AddressRecord):
                continue
            for text in texts.intersection(values(cast(list[list[str]], raw["tags"]), "i")):
                keys = each.setdefault(text, {})
                if len(keys) < self._caps.paid_keys:
                    keys[found.key] = None
        return {k for keys in each.values() for k in keys}

    def _sent(self, event: Mapping[str, object]) -> None:
        """Store an event a relay accepted, when it holds, Fuzz reads it, it
        is a relay list or a filter the program names matches it, and a
        filter followed on the read relays matches it."""
        raw = dict(event)
        if problem(raw) is not None:
            return
        named = raw.get("kind") == keep.RELAY_LIST or self._store.extra(raw)
        if not named and held(raw, self._base.chain) is None:
            return
        with self._lock:
            filters = [f for url in self._read_relays for f in self._followed.filters.get(url, ())]
            if not self._stopped and any(keep.matches(f, raw) for f in filters):
                self._store.add([raw])


def _age(tx: ChainTx) -> tuple[bool, int]:
    """Sorts transactions newest first, those in the mempool before any."""
    return tx.block is not None, -(tx.height or 0)


def _pays(txs: Iterable[ChainTx], named: set[BitcoinAddress]) -> tuple[BitcoinAddress, ...]:
    """The Bitcoin addresses other than named the transactions' outputs pay,
    each once, in order."""
    outputs = (BitcoinAddress(o.script) for tx in txs for o in tx.transaction.outputs)
    return unique(a for a in outputs if script_type(a) is not None and a not in named)


def _split(filter: Filter, held: Callable[[Filter], bool]) -> tuple[Filter | None, Filter | None]:
    """The filter's values held and the rest, each as the filter with those
    values, or None when there are none."""
    found = _reqs.along(filter)
    if not found:
        return (filter, None) if held(filter) else (None, filter)
    hit = {value for value in found if held(_reqs.holding(filter, [value]))}
    miss = [value for value in dict.fromkeys(found) if value not in hit]
    kept = [value for value in dict.fromkeys(found) if value in hit]
    return (
        _reqs.holding(filter, kept) if kept else None,
        _reqs.holding(filter, miss) if miss else None,
    )


def _covers(filter: Filter, kind: int, author: Key, d: str | None = None) -> bool:
    """The filter may match an event of kind by author, with d when given."""
    named = next((wanted for letter, wanted in filter.tags if letter == "d"), None)
    return (
        (not filter.kinds or kind in filter.kinds)
        and (not filter.authors or author in filter.authors)
        and (d is None or named is None or d in named)
    )


def _up(status: Status | None, own: frozenset[str]) -> bool:
    """The relay is caught up, with none of own over its REQ budget."""
    return status is not None and status.caught_up and not own & status.left


class KeptRelays:
    """kept.relays: the Relays of the kept mode."""

    def __init__(self, kept: Kept) -> None:
        self.kept = kept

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
        kept = self.kept
        with kept._lock:
            found = kept._followed
        statuses = {status.relay: status for status in kept._loop.status()}
        asked = [relay_url(url) or url for url in relays]
        have = [found.held(url, statuses.get(url)) for url in asked]
        unlisted = frozenset(outbox) - found.keys

        def held(item: Filter) -> bool:
            need = _units(item)
            bare = need
            if item.authors and item.tags:
                each = (replace(item, tags=(), authors=(a,)) for a in item.authors)
                bare = frozenset[str]().union(*map(_units, each))
            return bool(need and asked and not named and not unlisted & set(item.authors)) and all(
                need <= on or bare <= on for on in have
            )

        stored: list[Filter] = []
        rest: list[Filter] = []
        for filter in filters:
            hit, miss = _split(filter, held)
            stored += [hit] if hit is not None else []
            rest += [miss] if miss is not None else []
        events: dict[object, Mapping[str, object]] = {}
        missed: list[str] = []
        with kept._lock:
            if kept._stopped:
                rest, stored = [*rest, *stored], []
            for filter in stored:
                limit = cap if filter.limit is None else min(filter.limit, cap)
                got = kept._store.events([filter.capped(cap)])
                missed += asked if len(got) >= limit else []
                events.update((e["id"], e) for e in got)
            capped_keys, capped_at = kept._store.capped()
            large = kept._store.too_large(stored) if stored else ()
        if stored:
            missed += [url for url in asked if not _up(statuses.get(url), frozenset())]
            for k in outbox:
                own = found.own.get(k, frozenset())
                urls = found.outboxes.get(k, ())
                missed += [u for u in urls if u not in asked and not _up(statuses.get(u), own)]
        answer = RelayAnswer((), ())
        if rest:
            answer = kept._base.relays.query(
                rest, relays, outbox=outbox, timeout=timeout, cap=cap, named=named
            )
        for event in answer.events:
            events.setdefault(event["id"], event)
        keys = [k for k, kind in capped_keys if any(_covers(f, kind, k) for f in stored)]
        at = [c for c in capped_at if any(_covers(f, *parts_of(c)) for f in stored)]
        given = dict(answer.outboxes)
        more = [(k, found.outboxes[k]) for k in outbox if k in found.outboxes and k not in given]
        # The store's own report, only when it has something to say.
        said = (RelayReport("kept", eose=True, too_large=large),) if large else ()
        return RelayAnswer(
            tuple(events.values()),
            unique([*answer.missed, *missed]),
            (*answer.reports, *said),
            (*answer.outboxes, *more),
            unique([*answer.keys, *keys]),
            unique([*answer.coordinates, *at]),
        )

    def send(
        self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
    ) -> tuple[Outcome, ...]:
        outcomes = self.kept._base.relays.send(event, relays, timeout=timeout)
        if any(outcome.status == "accepted" for outcome in outcomes):
            self.kept._sent(event)
        return outcomes
