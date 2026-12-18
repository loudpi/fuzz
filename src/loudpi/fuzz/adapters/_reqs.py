"""The REQs the kept loop sends one relay, pure but for paged(), which asks
through the function it is given.

A followed item is one filter with one value where a read's filter holds a
list: one author for a kind group, one d value for a coordinate, one #i or
#a value. items() splits filters into items; merged() joins items that differ
only in that value into one filter, at most VALUES values to a list. A live
REQ holds merged filters, each with limit 1, at most FILTERS of them and
SIZE bytes of JSON; plan() fills at most budget() REQs, in the order the
items come, and leaves the rest out. A relay's max_subscriptions comes from
NIP-11, SUBSCRIPTIONS when it gives none; two stay free, one for the swap of
a live REQ and one for a catch-up.

paged() reads one filter back by until: the first page with the until
given or none, each next one with until T, which NIP-01 reads as at or
before T, T the oldest created_at in the page before. A page is known cut
short when the page after it holds an event it did not: the relay gives at
most that many events at once. A page with no event older than T ends the
read when it holds fewer events than the largest page known cut short, or,
with none known, fewer than CAP: the relay gave all it holds. Otherwise
more events may share second T than the relay gives at once: the read names
T as unsure and moves on to T less 1. Each page goes to the function that
asked for it, and paged() keeps only the ids of the page before.
"""

import json
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, replace

from ..events.nip01 import JsonObject
from ..model.values import Key
from ..ports import CAP, Filter

VALUES = 100
FILTERS = 10
SIZE = 32 * 1024
SUBSCRIPTIONS = 10
# A sample REQ's subscription id, as long as the ones the kept loop makes.
SUB = "0" * 16


def axis(item: Filter) -> str:
    """The field whose list items() splits: the first tag, or the authors."""
    return item.tags[0][0] if item.tags else "authors"


def along(filter: Filter) -> tuple[str, ...]:
    """The values of filter's axis."""
    return filter.tags[0][1] if filter.tags else filter.authors


def holding(filter: Filter, values: Sequence[str]) -> Filter:
    """filter with values on its axis."""
    if filter.tags:
        letter = filter.tags[0][0]
        return replace(filter, tags=((letter, tuple(values)), *filter.tags[1:]))
    return replace(filter, authors=tuple(Key(value) for value in values))


def items(filters: Iterable[Filter]) -> tuple[Filter, ...]:
    """Each filter split into one item per value of its axis, each once."""
    found: dict[Filter, None] = {}
    for filter in filters:
        values = along(filter)
        if not values:
            found[filter] = None
        for value in values:
            found[holding(filter, [value])] = None
    return tuple(found)


def name(item: Filter) -> str:
    """The item as its store marks name it: its filter's JSON, keys sorted."""
    return json.dumps(item.as_json(), sort_keys=True, separators=(",", ":"))


def groups(filters: Iterable[Filter]) -> list[tuple[Filter, tuple[Filter, ...]]]:
    """The merged filters, each with the items it holds, in the order the
    items come. An item with no value on its axis stays a filter alone."""
    found: dict[tuple[bool, Filter], dict[str, Filter]] = {}
    for item in items(filters):
        values = along(item)
        rest = holding(item, []) if values else item
        found.setdefault((bool(values), rest), {})[values[0] if values else ""] = item
    merged = []
    for (valued, rest), held in found.items():
        pairs = list(held.items())
        for start in range(0, len(pairs), VALUES):
            chunk = pairs[start : start + VALUES]
            joined = holding(rest, [value for value, _ in chunk]) if valued else rest
            merged.append((joined, tuple(item for _, item in chunk)))
    return merged


def merged(filters: Iterable[Filter]) -> list[Filter]:
    return [filter for filter, _ in groups(filters)]


def live(filter: Filter) -> dict[str, object]:
    """The filter's JSON in a live REQ: new events, and at most one stored
    event, so the relay sends EOSE. nostr-rs-relay 0.10.0 sends none for a
    REQ whose filters all have limit 0."""
    return {**filter.as_json(), "limit": 1}


def size(filters: Sequence[Filter]) -> int:
    """The bytes of a REQ holding the filters, live."""
    return len(json.dumps(["REQ", SUB, *(live(f) for f in filters)]).encode())


def budget(subscriptions: int | None) -> int:
    """The live REQs one relay holds, its max_subscriptions less two, at least one."""
    return max(1, (SUBSCRIPTIONS if subscriptions is None else subscriptions) - 2)


@dataclass(frozen=True, slots=True)
class Plan:
    """The live REQs of one relay, each its merged filters; the items they
    hold; and the items left out over the budget."""

    reqs: tuple[tuple[Filter, ...], ...]
    followed: tuple[Filter, ...]
    left: tuple[Filter, ...]


def plan(filters: Iterable[Filter], budget: int) -> Plan:
    reqs: list[list[Filter]] = []
    followed: list[Filter] = []
    left: list[Filter] = []
    for filter, held in groups(filters):
        last = reqs[-1] if reqs else None
        if last is not None and len(last) < FILTERS and size([*last, filter]) <= SIZE:
            last.append(filter)
        elif len(reqs) < budget:
            reqs.append([filter])
        else:
            left += held
            continue
        followed += held
    return Plan(tuple(tuple(req) for req in reqs), tuple(followed), tuple(left))


# One REQ asked: its events, or None when the relay did not answer it whole.
type Ask = Callable[[Filter], Awaitable[list[JsonObject] | None]]


@dataclass(frozen=True, slots=True)
class Paged:
    """What paged() read: the seconds at which the relay may hold more than
    it gave; and the most events a page known cut short held, 0 if none."""

    unsure: tuple[int, ...]
    largest: int


async def paged(ask: Ask, filter: Filter, until: int | None, largest: int) -> Paged | None:
    """filter read back from until, or with none from the newest event, one
    dated ahead of the local clock among them; each page at most CAP events.
    largest is the most events a page of this relay known cut short held
    before, 0 if none. None when a page was not read whole."""
    unsure: list[int] = []
    at = until
    before: tuple[str, ...] = ()
    while True:
        page = await ask(replace(filter, until=at, limit=CAP))
        if page is None:
            return None
        ids = tuple(e["id"] for e in page)
        if before and not set(ids) <= set(before):
            largest = max(largest, len(before))
        before = ids
        older = [e["created_at"] for e in page if at is None or e["created_at"] < at]
        if older:
            at = min(older)
            continue
        if at is None or not page or len(page) < (largest or CAP):
            break
        unsure.append(at)
        if at == 0 or (filter.since is not None and at <= filter.since):
            break
        at -= 1
    return Paged(tuple(unsure), largest)
