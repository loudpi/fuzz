"""What a store keeps of the events the kept mode reads: one pure module
every store calls, so each keeps the same events.

A store applies no kind 5: the View applies deletions as the Fuzz text
reads them. So no cap drops a held kind 5 while the store holds an event
it names. A store keeps the newest version at each coordinate of an
addressable or replaceable kind, the largest created_at, ties to the
lowest id (NIP-01, terms.latest), and the newest address record per key
and Bitcoin address. Every other event Fuzz reads stays up to its cap:

- address records: at most Caps.addresses Bitcoin addresses per key, a
  record naming a followed address apart; and per followed address, the
  records of at most Caps.keys keys not followed. A further key's record is
  set aside, and comes back when that key names a second address, so the
  key still has no Bitcoin address. Neither cap changes what
  terms.bitcoin_address_of answers. Caps.keys holds back no record of a
  key naming another address, so only Caps.events bounds those keys;
- publications and patron proofs: Caps.publications and Caps.proofs
  coordinates per key, the newest staying;
- kind 5: Caps.deletions per key. Past it the oldest naming no event or
  coordinate the store holds goes, and when each names one, the arriving
  one goes;
- sets: the followed coordinates, and those a filter of Follows.extra
  matches;
- relay lists (NIP-65): the newest per key;
- the events a filter of Follows.extra matches, the filters the program
  names beside the Fuzz kinds: of a kind above, by its rule; of any other
  kind, and sets not followed, Caps.extra per key and kind, the newest
  staying, a followed set counting for none. Those of OWNED kinds are
  own(). The rest, kind 5 among them, are followed events, Caps.followed of
  them in all, the one stored longest ago going past it;
- the whole store: Caps.events. Past it an event not own() goes, the one
  stored longest ago of the first of these with any left: the derived
  events that decide no payment; the followed events; the derived address
  records, patron proofs, kind 5, mute lists and relay lists; and the
  address records naming a followed address. So a followed event pushes
  out none that decides a payment. Under either cap a kind 5 naming a held
  event goes only after that event, so not while that event is own(), nor
  before the cap reaches that event's turn. Once
  a kind 5 of a key is dropped, a followed event of that key no newer than
  it is not held, as the kind 5 may name it: a deleted event does not come
  back as live, and reads of the key and kind are missed. Taking a record can
  change what terms.bitcoin_address_of answers. With none left, the
  arriving event goes and the store is full. A follow() under which an
  event a cap of the whole store took is own() forgets its refused entry,
  so the event is read again.

decide() says what one arriving event changes, and evict() what the whole
store's cap takes, each as a Change the store applies. Each reads the
store through Held. An event a cap drops, one superseded and one refused
go to the store's refused table, as a ports.Refused.
"""

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from typing import Any, Protocol, cast

from . import _fuzz as fuzz
from .events import addressable, replaceable
from .events.deletion import DELETION, SET, own_coordinate
from .events.tags import first, identifier, values
from .model.events import record_address
from .model.values import BitcoinNetwork, Coordinate, Key, RefusedError, address_text
from .ports import Filter, Follows, Refused

# An event as JSON, already checked.
type Event = dict[str, Any]

RELAY_LIST = 10002  # NIP-65
# The i tag value of an address record before its Bitcoin address.
ADDRESS = "bitcoin:address:"
KINDS = frozenset(
    {fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND, SET, DELETION, RELAY_LIST}
)
MUTE_LIST = 10000  # NIP-51
# The kinds that decide a payment, or whom a program pays.
DECIDING = frozenset({fuzz.ADDRESS_KIND, fuzz.PATRON_PROOF_KIND, DELETION, MUTE_LIST, RELAY_LIST})
# The kinds of DECIDING a followed filter's events of which are own(): a
# key writes many kind 5, so those are followed events.
OWNED = DECIDING - {DELETION}
# The prefixes of a bech32 Bitcoin address string: mainnet, test networks, regtest.
BECH32 = ("bc1", "tb1", "bcrt1")


@dataclass(frozen=True, slots=True)
class Caps:
    """How much a store keeps, each one a count of at least one, or
    RefusedError. paid and paid_keys bound the addresses and keys a read's
    step 5 follows, which the kept loop applies, not the store."""

    addresses: int = 2
    keys: int = 2
    publications: int = 2000
    proofs: int = 2000
    deletions: int = 2000
    paid: int = 500
    paid_keys: int = 2
    events: int = 200_000
    refused: int = 20_000
    extra: int = 2000
    followed: int = 20_000

    def __post_init__(self) -> None:
        for field in fields(self):
            number = getattr(self, field.name)
            if number < 1:
                raise RefusedError(f"a store's {field.name} cap is at least one, not {number}")


@dataclass(frozen=True, slots=True)
class Change:
    """What a store does for one event: hold add, taking each out of the
    refused table; remove the held ids; record refuse, marked as the whole
    store's cap's when whole; set aside the address records of aside with
    their refused entries; and report dropped, keys, coordinates and full
    in its Added."""

    add: tuple[Event, ...] = ()
    remove: tuple[str, ...] = ()
    refuse: tuple[Refused, ...] = ()
    dropped: tuple[str, ...] = ()
    keys: tuple[tuple[Key, int], ...] = ()
    coordinates: tuple[Coordinate, ...] = ()
    aside: tuple[Event, ...] = ()
    full: bool = False
    whole: bool = False


class Held(Protocol):
    """What the keep rules ask of a store."""

    def event(self, id: str) -> Event | None:
        """The held event with this id."""
        ...

    def at(self, place: str) -> Event | None:
        """The held event at a place of an addressable or replaceable
        event, or of an address record."""
        ...

    def of(self, kind: int, key: str) -> list[Event]:
        """The held events of kind by key."""
        ...

    def count(self, kind: int, key: str) -> int:
        """How many events of kind by key are held."""
        ...

    def oldest(self, kind: int, key: str) -> Event:
        """The held event of kind by key that ranked() puts last, of a kind
        and key that has one held."""
        ...

    def keys_naming(self, address: str) -> set[str]:
        """The keys of the held address records naming address."""
        ...

    def refused(self, id: str) -> bool: ...

    def aside(self, key: str) -> list[Event]:
        """The address records of key set aside."""
        ...

    def total(self) -> int:
        """How many events are held."""
        ...

    def followed(self, follows: Follows) -> int:
        """How many held events are of tier() 1."""
        ...

    def lost_deletion(self, key: str) -> int:
        """The largest created_at of the refused kind 5 of key, or -1."""
        ...

    def derived(self, follows: Follows, tier: int) -> Iterator[Event]:
        """The held events not own() of the tier(), in the order stored."""
        ...


def named(event: Event) -> str:
    """The Bitcoin address string of an address record, bech32 in lower case."""
    text = first(event["tags"], "bitcoin") or ""
    return text.lower() if text.lower().startswith(BECH32) else text


def place(event: Event) -> str:
    """Where the event sits, as ports.Refused writes it."""
    kind, key = event["kind"], event["pubkey"]
    if kind == fuzz.ADDRESS_KIND:
        return f"{kind}:{key}:{ADDRESS}{named(event)}"
    return f"{kind}:{key}:{identifier(event) if addressable(kind) else ''}"


def entry(event: Event) -> Refused:
    return Refused(event["id"], event["created_at"], place(event))


def too_large(
    filters: Sequence[Filter],
    refused: Iterable[Refused],
    select: Callable[[Sequence[Filter]], Sequence[Sequence[Event]]],
) -> tuple[tuple[int, str], ...]:
    """ports.Store.too_large, from the entries refused for size and select, a
    store's own of the held events each filter matches, which is called only
    when a filter covers an entry."""
    covered: list[Refused] = []
    wanted: dict[int, Filter] = {}
    for entry in sorted(refused, key=lambda r: r.id):
        matching = [n for n, f in enumerate(filters) if covers(f, entry)]
        if matching:
            covered.append(entry)
            wanted.update((n, filters[n]) for n in matching)
    if not covered:
        return ()
    held = [event for matched in select(list(wanted.values())) for event in matched]
    versions: dict[str, Event] = {}
    for event in held:
        kind = event["kind"]
        if kind == fuzz.ADDRESS_KIND or replaceable(kind) or addressable(kind):
            versions[place(event)] = event
    found = []
    for entry in covered:
        version = versions.get(entry.place)
        if version and newer(version, {"id": entry.id, "created_at": entry.created_at}):
            continue
        kind_text, key, _ = entry.place.split(":", 2)
        found.append((int(kind_text), key))
    return tuple(found)


def newer(one: Event, other: Event) -> bool:
    """one is the newer version: a larger created_at, ties to the lower id."""
    return (one["created_at"], other["id"]) > (other["created_at"], one["id"])


def extra(event: Event, follows: Follows) -> bool:
    """A filter the program names beside the Fuzz kinds matches the event."""
    return any(matches(filter, event) for filter in follows.extra)


def own(event: Event, follows: Follows) -> bool:
    """The event is of the program's own keys, of a set it follows, or of
    an OWNED kind and one a filter it names matches."""
    if event["pubkey"] in follows.keys or place(event) in follows.sets:
        return True
    return event["kind"] in OWNED and extra(event, follows)


def spared(event: Event, follows: Follows) -> bool:
    """The event is an address record naming a followed address."""
    return event["kind"] == fuzz.ADDRESS_KIND and named(event) in follows.addresses


def tier(event: Event, follows: Follows) -> int:
    """When the whole store's cap takes an event not own(): 0 first, a
    derived event that decides no payment; 1, a followed event, one a filter
    the program names matches; 2, a derived event of a DECIDING kind; 3, a
    record spared()."""
    if spared(event, follows):
        return 3
    followed = extra(event, follows)
    if event["kind"] in DECIDING and not (followed and event["kind"] == DELETION):
        return 2
    return int(followed)


def regained(refused: Refused, follows: Follows) -> bool:
    """The refused event is own() under follows, as its place says."""
    kind, key, _ = refused.place.split(":", 2)
    if key in follows.keys or refused.place in follows.sets:
        return True
    return int(kind) in OWNED and any(covers(filter, refused) for filter in follows.extra)


def opened(refused: Refused, before: Follows, after: Follows) -> bool:
    """after follows the place of a refused set or address record that
    before did not, or a filter after names may match the refused event
    where none of before's may, so the event is read again."""
    if any(covers(f, refused) for f in after.extra - before.extra) and not any(
        covers(f, refused) for f in before.extra
    ):
        return True
    kind, key, rest = refused.place.split(":", 2)
    if int(kind) == SET:
        return refused.place in after.sets - before.sets
    if int(kind) == fuzz.ADDRESS_KIND:
        address = rest.removeprefix(ADDRESS)
        return address in after.addresses - before.addresses or key in after.keys - before.keys
    return False


def grows(before: Follows, after: Follows) -> bool:
    """after follows a key, address or set before did not."""
    return bool(
        after.keys - before.keys
        or after.addresses - before.addresses
        or after.sets - before.sets
        or after.extra - before.extra
    )


def matches(filter: Filter, event: Event) -> bool:
    """The event matches the filter as NIP-01 reads it, its limit apart."""
    tags = event["tags"]
    return (
        (not filter.ids or event["id"] in filter.ids)
        and (not filter.kinds or event["kind"] in filter.kinds)
        and (not filter.authors or event["pubkey"] in filter.authors)
        and (filter.since is None or event["created_at"] >= filter.since)
        and (filter.until is None or event["created_at"] <= filter.until)
        and all(set(values(tags, letter)) & set(wanted) for letter, wanted in filter.tags)
    )


def names_asked(
    raw: Mapping[str, object], filters: Sequence[Filter], chain: BitcoinNetwork
) -> bool:
    """False for an address record that the filters matching it ask for by
    its i tag alone, when its bitcoin tag names none of the Bitcoin addresses
    they ask for. It is skipped before any signature is checked."""
    if raw["kind"] != fuzz.ADDRESS_KIND:
        return True
    named = record_address(raw, chain)
    text = None if named is None else ADDRESS + address_text(named, chain)
    for filter in filters:
        if matches(filter, cast(Event, raw)):
            asked = dict(filter.tags).get("i")
            if asked is None or text in asked:
                return True
    return False


def covers(filter: Filter, refused: Refused) -> bool:
    """The filter may match the refused event: as matches() reads it from
    its place. The place holds no tag but the first d of an addressable
    event, so every other tag counts as a match: an address record's i tag
    need not name the address its bitcoin tag does."""
    kind, key, rest = refused.place.split(":", 2)
    number = int(kind)

    def tag(letter: str, wanted: Sequence[str]) -> bool:
        return letter != "d" or not addressable(number) or rest in wanted

    return (
        (not filter.ids or refused.id in filter.ids)
        and (not filter.kinds or number in filter.kinds)
        and (not filter.authors or key in filter.authors)
        and (filter.since is None or refused.created_at >= filter.since)
        and (filter.until is None or refused.created_at <= filter.until)
        and all(tag(letter, wanted) for letter, wanted in filter.tags)
    )


def decide(held: Held, event: Event, follows: Follows, caps: Caps) -> Change:
    """What one arriving event changes in the store."""
    kind = event["kind"]
    if held.event(event["id"]) is not None or held.refused(event["id"]):
        return Change()
    fuzzed = kind in KINDS and (kind != SET or place(event) in follows.sets)
    if not fuzzed and not extra(event, follows):
        return Change(refuse=(entry(event),))
    if (
        kind != DELETION
        and not own(event, follows)
        and extra(event, follows)
        and event["created_at"] <= held.lost_deletion(event["pubkey"])
    ):
        return dropping(event, key=True, at=addressable(kind))
    single = kind == fuzz.ADDRESS_KIND or replaceable(kind) or addressable(kind)
    older = held.at(place(event)) if single else None
    if older is not None:
        if newer(older, event):
            return Change(refuse=(entry(event),))
        return Change(add=(event,), remove=(older["id"],), refuse=(entry(older),))
    if kind == fuzz.ADDRESS_KIND:
        return record(held, event, follows, caps)
    if kind == fuzz.PUBLICATION_KIND:
        return newest(held, event, caps.publications)
    if kind == fuzz.PATRON_PROOF_KIND:
        return newest(held, event, caps.proofs)
    if kind == DELETION:
        return deletion(held, event, caps)
    if fuzzed:
        return Change(add=(event,))
    return named_kind(held, event, follows, caps.extra)


def dropping(event: Event, *, key: bool = False, at: bool = False) -> Change:
    """The event dropped by a cap, its key or coordinate named."""
    return Change(
        refuse=(entry(event),),
        dropped=(event["id"],),
        keys=((Key(event["pubkey"]), event["kind"]),) if key else (),
        coordinates=(Coordinate(place(event)),) if at else (),
    )


def record(held: Held, event: Event, follows: Follows, caps: Caps) -> Change:
    """A record of an address no held record of its key names. Each held
    record of the key names an address of its own, so their count is the
    count of addresses. A key not followed that names no other address has
    its record naming a followed address set aside while Caps.keys other
    such keys name it; else its records set aside come back with it."""
    key, address = event["pubkey"], named(event)
    names = held.count(fuzz.ADDRESS_KIND, key)
    back = [] if key in follows.keys else returned(held, key, address)
    if address in follows.addresses and key not in follows.keys:
        others = held.keys_naming(address) - follows.keys - {key}
        if len(others) >= caps.keys and not names and not back:
            return replace(dropping(event, key=True), aside=(event,))
    elif names >= caps.addresses and address not in follows.addresses:
        return dropping(event)
    remove = [older for found in back if (older := held.at(place(found))) is not None]
    return Change(
        add=(event, *back),
        remove=tuple(older["id"] for older in remove),
        refuse=tuple(entry(older) for older in remove),
    )


def returned(held: Held, key: str, address: str) -> list[Event]:
    """The records of key set aside that come back with a record naming
    address: the newest per other address, when no newer one is held."""
    back: dict[str, Event] = {}
    for found in held.aside(key):
        other = named(found)
        if other != address and (other not in back or newer(found, back[other])):
            back[other] = found
    return [
        found
        for found in back.values()
        if (older := held.at(place(found))) is None or newer(found, older)
    ]


def newest(held: Held, event: Event, cap: int) -> Change:
    """A new coordinate of a key whose coordinates of that kind are capped:
    the oldest goes, the arriving one when it is the oldest."""
    if held.count(event["kind"], event["pubkey"]) < cap:
        return Change(add=(event,))
    oldest = held.oldest(event["kind"], event["pubkey"])
    if not newer(event, oldest):
        return dropping(event, at=True)
    return replace(dropping(oldest, at=True), add=(event,), remove=(oldest["id"],))


def named_kind(held: Held, event: Event, follows: Follows, cap: int) -> Change:
    """A new event of a key and kind a filter the program names matches,
    capped as newest() caps one, the followed sets held of that key and
    kind apart. The oldest goes, the arriving one when it is the oldest,
    its coordinate named for an addressable kind, else its key and kind."""
    kind, key = event["kind"], event["pubkey"]
    count = held.count(kind, key)
    spared: list[Event] = []
    if count >= cap and kind == SET:
        mine = f"{kind}:{key}:"
        spared = [e for at in follows.sets if at.startswith(mine) and (e := held.at(at))]
    if count - len(spared) < cap:
        return Change(add=(event,))
    oldest = held.oldest(kind, key)
    if spared:
        ids = {e["id"] for e in spared}
        oldest = ranked([e for e in held.of(kind, key) if e["id"] not in ids])[-1]
    named = {"key": not addressable(kind), "at": addressable(kind)}
    if not newer(event, oldest):
        return dropping(event, **named)
    return replace(dropping(oldest, **named), add=(event,), remove=(oldest["id"],))


def names_held(held: Held, deletion: Event) -> bool:
    """The kind 5 names an event or coordinate of its own key the store holds."""
    return bool(named_held(held, deletion))


def named_held(held: Held, deletion: Event) -> list[Event]:
    """The held events of its own key the kind 5 names, by id or coordinate."""
    key, tags = deletion["pubkey"], deletion["tags"]
    found = [held.event(id) for id in values(tags, "e")]
    found += [held.at(at) for at in values(tags, "a") if own_coordinate(at, key)]
    return [e for e in found if e is not None and e["pubkey"] == key]


def deletion(held: Held, event: Event, caps: Caps) -> Change:
    if held.count(DELETION, event["pubkey"]) < caps.deletions:
        return Change(add=(event,))
    mine = held.of(DELETION, event["pubkey"])
    free = [found for found in (*mine, event) if not names_held(held, found)]
    if not free:
        return dropping(event, key=True)
    gone = ranked(free)[-1]
    if gone is event:
        return dropping(event, key=True)
    return replace(dropping(gone, key=True), add=(event,), remove=(gone["id"],))


def evict(held: Held, arriving: Sequence[Event], follows: Follows, caps: Caps) -> Change:
    """What the whole store's caps take once arriving is held: past
    Caps.followed the followed event stored longest ago, and past
    Caps.events the event stored longest ago of the lowest tier(). For a
    kind 5
    naming held events, the first of them, or none while one is own().
    With none to take, the first of arriving still held, and the store is
    full."""
    # A store holding no more than Caps.followed need not count them.
    if held.total() > caps.followed and held.followed(follows) > caps.followed:
        gone = next_taken(held, follows, (1,))
        if gone is not None:
            return taking(gone, full=False)
    if held.total() <= caps.events:
        return Change()
    gone = next_taken(held, follows, range(4))
    if gone is not None:
        return taking(gone, full=False)
    gone = next((e for e in arriving if held.event(e["id"]) is not None), None)
    return Change() if gone is None else taking(gone, full=True)


def next_taken(held: Held, follows: Follows, tiers: Sequence[int]) -> Event | None:
    """The event a cap of the whole store takes next of tiers: the first
    stored, or for a kind 5 naming held events the first of those. A kind 5
    naming one own(), or one of a tier() this cap has not reached, is left
    where it is."""
    for n, turn in enumerate(tiers):
        reached = tiers[: n + 1]
        for found in held.derived(follows, turn):
            named = named_held(held, found) if found["kind"] == DELETION else []
            if all(not own(e, follows) and tier(e, follows) in reached for e in named):
                return (*named, found)[0]
    return None


def taking(gone: Event, *, full: bool) -> Change:
    """The held event the whole store's cap takes."""
    change = dropping(gone, key=True, at=addressable(gone["kind"]))
    return replace(change, remove=(gone["id"],), full=full, whole=True)


def ranked(events: Sequence[Event]) -> list[Event]:
    """Newest first, ties to the lowest id."""
    return sorted(events, key=lambda found: (-found["created_at"], found["id"]))
