"""The relay adapter: Nostr relays on nostr-sdk, a ports.Relays.

NostrRelays reads with filters from the relays given and the relays named
for the call and, for each outbox key, from the write relays of its newest
relay list (NIP-65), at most MAX_OUTBOX of them; and sends an event to the
relays named alone, never to one an event names. Each call runs one
nostr-sdk client in a loop of its own (adapters._loop), shut down before the
call returns.

Every relay passes the host guard (adapters.outbound) before nostr-sdk is
given it: a ws or wss URL with no credentials, whose name resolves to public
addresses only, or to loopback ones when the adapter is made with
loopback=True. nostr-sdk connects only to the relays added, so the guard
holds for every connection, and it connects to the addresses the guard
checked, through adapters._pinned, never to a name it looks up again. The
guard is not nostr-sdk's AdmitPolicy, the first
choice: nostr-sdk 0.45.2 calls a Python AdmitPolicy from its own
threads, where it finds no event loop unless uniffi_set_event_loop sets one
for the whole process, which the library's one loop per call rules
out.

A query gives every event seen whose id and signature hold (NIP-01) and that
matches a filter asked, at most the filter's limit, and at most the cap, per
relay, each once, kind 5 included, so only the View applies withdrawals; a
report per relay tried, the guard's refusals among them; and the write relays
read for each outbox key. Each filter is its own REQ, sent with its limit.
A relay that sends CLOSED, with any reason, or no EOSE in time, or as many
events as the limit, or more, is missed: it was not read whole.

A relay is read within limits (adapters._pinned). One past the bytes it, or
the call's relays together, may send is cut and missed, its report says why,
and a query keeps none of its events. An event past MAX_EVENT bytes or
MAX_TAGS tags, or for a list asked of its author past MAX_LIST_EVENT or
MAX_LIST_TAGS, is left out alone, and its relay's report names the event's kind
and claimed author in too_large. Past the tags a query may hold,
events of many tags, or of tags of many strings, are left out and their
relay is capped. An event that
matches no filter asked, or whose id or signature does not hold, is left out
and not reported.
"""

import ast
import asyncio
import datetime
import json
import re
import secrets
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import partial
from http import HTTPStatus
from typing import cast

from nostr_sdk import (
    Client,
    ClientBuilder,
    ClientNotification,
    ClientNotificationStream,
    Event,
    NostrSdkError,
    RelayMessageEnum,
    RelayOptions,
    RelayStatus,
    RelayUrl,
    ReqExitPolicy,
    ReqTarget,
    SendEventTarget,
)
from nostr_sdk import Filter as SdkFilter

from .. import relay_lists
from ..events.nip01 import JsonObject, problem
from ..model.values import Key, OutOfTimeError, RefusedError
from ..network import relay_url
from ..ports import CAP, Filter, Outcome, OutcomeStatus, RelayAnswer, RelayReport
from . import outbound
from ._loop import run_call
from ._pinned import QUERY_BYTES, RELAY_BYTES, Pins, limits

# A REQ's stream ends at the relay's EOSE: its stored events, no live
# subscription. nostr-sdk's generated binding leaves this constructor
# unannotated.
EXIT_ON_EOSE = cast(Callable[[], ReqExitPolicy], ReqExitPolicy.EXIT_ON_EOSE)
# The messages that end a REQ.
ENDS = (RelayMessageEnum.END_OF_STORED_EVENTS, RelayMessageEnum.CLOSED)
# Seconds the EOSE or CLOSED of a REQ may still come once its stream has ended
# on a connection that closed: it is in this process by then, if it was sent.
SETTLE = 0.2
# The largest event and the most tags taken from a relay. strfry, which most
# public relays run, refuses over 64 KiB and 2000 tags; twice its size leaves
# room for a long follow list from a relay that takes one. loudpi's largest
# event in December 2026 was 2 kB with 13 tags.
MAX_EVENT = 128 * 1024
MAX_TAGS = 2000
# A key's own lists grow long: a follow list (kind 3) and kinds 10000 to
# 30003, mutes and curation sets among them. From a filter that names the
# event's author they are taken up to these, so a stranger's event that only
# matches a tag is held to the lower two. The relay and query budgets
# (adapters._pinned) bound them all the same.
MAX_LIST_EVENT = 512 * 1024
MAX_LIST_TAGS = 10_000
# The client's notification buffer, in messages. A read takes its events from
# the stream of each REQ. This buffer carries the REQ's EOSE or CLOSED, and a
# relay whose end is pushed out of it is late, never whole (fetch()). It holds
# what eight relays send for one REQ at the default cap, each event two
# messages, with none read yet. A client holds all of it, about 170 bytes a
# message, and each call makes a client: 1 << 16 took 11 MB each.
NOTES = 1 << 13
# Seconds a call gives its client to shut down and listen() to end.
ENDING = 1.0
# The most events one REQ of a read asks for. nostr-sdk holds what each relay
# sends in a channel of 2048 messages, and ends the stream of a reader that
# falls further behind as if it were whole (nostr-sdk 0.45.2). PAGE events and
# their EOSE fit it, so a relay that keeps to the limit cannot be cut; a larger
# limit is read back a page at a time, by until. A relay that sends past the
# limit is cut only after more than PAGE events, and so is capped.
PAGE = 1000
# The write relays read for one outbox key: the first of its newest list.
MAX_OUTBOX = 20
# rustls's name of a TLS failure in nostr-sdk's text, and the words before it.
TLS_FAILURES = (
    (r"invalid peer certificate: ([A-Za-z]+)", "certificate"),
    (r"received fatal alert: ([A-Za-z]+)", "alert"),
    (r"received corrupt message of type ([A-Za-z]+)", "corrupt message"),
)
# The prefixes NIP-01 gives a relay's reason for refusing an event.
REFUSALS = (
    "duplicate:",
    "pow:",
    "blocked:",
    "rate-limited:",
    "invalid:",
    "restricted:",
    "mute:",
    "error:",
)
AUTH = "auth-required:"


def outcome(server: str, message: str) -> Outcome:
    """The Outcome of a relay that did not accept an event, from the reason
    nostr-sdk gives: a NIP-01 refusal, a NIP-42 request, a timeout, or a
    failure to reach the relay."""
    reason = message.strip()
    status: OutcomeStatus = "failed"
    if reason.startswith(AUTH):
        status = "auth"
    elif reason.startswith(REFUSALS):
        status = "refused"
    elif "timeout" in reason.lower() or "timed out" in reason.lower():
        status = "timeout"
    return Outcome(server, status, reason)


class NostrRelays:
    """Nostr relays on nostr-sdk: the relay adapter of fuzz.Client.

    relay_bytes and query_bytes bound what one query takes from one relay and
    from all of them, at most and by default 2 MiB and 8 MiB; each relay may
    send up to 256 KiB, or relay_bytes if less, once query_bytes are spent.
    Parsed events take more memory than their bytes: measured, long content
    1 time, a follow list 3 times, and many short tags or strings up to 12
    times. So a program counts that one query may hold 12 times query_bytes
    and 12 times 256 KiB for each relay. It is a bound on one query, not on
    the queries running at once, and Client.read makes several.
    """

    def __init__(
        self,
        *,
        loopback: bool = False,
        relay_bytes: int = RELAY_BYTES,
        query_bytes: int = QUERY_BYTES,
    ) -> None:
        for name, asked, most in (
            ("relay_bytes", relay_bytes, RELAY_BYTES),
            ("query_bytes", query_bytes, QUERY_BYTES),
        ):
            if not 1 <= asked <= most:
                raise RefusedError(f"{name} is from 1 to {most}, not {asked}")
        # Whether the guard admits relays on 127.0.0.1, ::1 and the like.
        self.loopback = loopback
        self.relay_bytes, self.query_bytes = relay_bytes, query_bytes

    def admitted(
        self, relays: Iterable[str], until: float, pins: Pins
    ) -> tuple[list[str], list[str]]:
        """The relays past the host guard, each once in its normal form, their
        checked addresses in pins, and those refused, as given."""
        passed: list[str] = []
        refused: list[str] = []
        for url in relays:
            normal = relay_url(url)
            try:
                if normal is None:
                    raise RefusedError("not a ws or wss relay URL")
                pins.pin(outbound.guard(normal, outbound.RELAY_SCHEMES, self.loopback, until))
            except RefusedError, outbound.OutOfTimeError:
                refused.append(url)
                continue
            if normal not in passed:
                passed.append(normal)
        return passed, refused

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
        asked = [f.capped(cap) for f in filters]
        lists = Filter(kinds=(relay_lists.RELAY_LIST,), authors=tuple(outbox)).capped(cap)
        if not asked:
            return RelayAnswer((), ())
        until = inner(timeout)
        reads: dict[str, Read] = {}
        pins = Pins(self.relay_bytes, self.query_bytes)
        given = self.tried(relays, reads, until, pins)
        extra = self.tried(named, reads, until, pins)
        try:
            return run_call(
                lambda: self._query(asked, given, extra, outbox, lists, reads, until, pins),
                max(0.0, timeout),
            )
        except OutOfTimeError:
            # The relays not read whole by now stand as missed.
            return answered(reads, ())

    async def _query(
        self,
        asked: list[Filter],
        given: list[str],
        extra: list[str],
        outbox: Sequence[Key],
        lists: Filter,
        reads: dict[str, Read],
        until: float,
        pins: Pins,
    ) -> RelayAnswer:
        outboxes: list[tuple[Key, tuple[str, ...]]] = []
        async with pins:
            client = new_client(pins)
            answers: dict[tuple[str, str], Answer] = {}
            # Taken before any REQ, so no end comes before it.
            listener = asyncio.create_task(listen(client.notifications(), answers))
            read_each = partial(fetch, client, until=until, pins=pins, answers=answers)
            try:
                for read in await read_each(given + extra, asked):
                    reads[read.relay] = read
                if outbox:
                    listed = await read_each(given, [lists])
                    for read in listed:
                        reads[read.relay] = joined(reads[read.relay], read)
                    write = relay_lists.outboxes(
                        e for read in listed for e in verified(read.events)
                    )
                    keys = dict.fromkeys(outbox)
                    outboxes = [(key, write[key][:MAX_OUTBOX]) for key in keys if key in write]
                    urls = (url for _, listed_urls in outboxes for url in listed_urls)
                    more = self.tried(urls, reads, until, pins)
                    for read in await read_each(more, asked):
                        reads[read.relay] = read
            finally:
                await closed(client, listener)
        return answered(reads, tuple(outboxes))

    def tried(
        self, relays: Iterable[str], reads: dict[str, Read], until: float, pins: Pins
    ) -> list[str]:
        """The relays past the host guard and not yet tried, each once in its
        normal form; each the guard refuses joins reads as such."""
        passed, refused = self.admitted(relays, until, pins)
        for url in refused:
            reads.setdefault(url, Read(url, (), False, error="refused by the host guard"))
        fresh = [url for url in passed if url not in reads]
        for url in fresh:
            reads[url] = Read(url, (), False, error="not read")
        return fresh

    def send(
        self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
    ) -> tuple[Outcome, ...]:
        try:
            signed = Event.from_json(json.dumps(dict(event)))
        except NostrSdkError:
            raise RefusedError("the event does not read as a NIP-01 event") from None
        until = inner(timeout)
        pins = Pins()
        passed, refused = self.admitted(relays, until, pins)
        guarded = tuple(Outcome(url, "failed", "refused by the host guard") for url in refused)
        try:
            sent = run_call(lambda: self._send(signed, passed, until, pins), max(0.0, timeout))
        except OutOfTimeError:
            sent = tuple(Outcome(name, "timeout", "out of time") for name in passed)
        return guarded + sent

    async def _send(
        self, signed: Event, passed: list[str], until: float, pins: Pins
    ) -> tuple[Outcome, ...]:
        if not passed:
            return ()
        async with pins:
            client = new_client(pins)
            try:
                urls = [RelayUrl.parse(name) for name in passed]
                for parsed in urls:
                    await client.add_relay(parsed, opts=relay_options(pins))
                why = await try_connect(client, left(halfway(until)))
                reached = [parsed for parsed in urls if await connected(client, parsed)]
                output = None
                if reached:
                    target = SendEventTarget.to(reached)
                    output = await client.send_event(signed, target, ok_timeout=left(until))
            finally:
                await client.shutdown()
        if output is None:
            return tuple(Outcome(name, "failed", why(pins, name)) for name in passed)
        # nostr-sdk names a relay by its own RelayUrl; each is read back here
        # by its place among those sent to.
        accepted = {str(parsed) for parsed in output.success}
        failed = {str(parsed): reason for parsed, reason in output.failed.items()}
        outcomes = []
        sent = {str(parsed) for parsed in reached}
        for name, parsed in zip(passed, urls, strict=True):
            if str(parsed) not in sent:
                outcomes.append(Outcome(name, "failed", why(pins, name)))
            elif str(parsed) in accepted:
                outcomes.append(Outcome(name, "accepted", ""))
            else:
                outcomes.append(outcome(name, failed.get(str(parsed), "no answer")))
        return tuple(outcomes)


def answered(
    reads: Mapping[str, Read], outboxes: tuple[tuple[Key, tuple[str, ...]], ...]
) -> RelayAnswer:
    """The answer of a query, from what each relay tried has sent."""
    events: dict[str, JsonObject] = {}
    reports = []
    for read in reads.values():
        kept = verified(read.events)
        for event in kept:
            events.setdefault(event["id"], event)
        ids = tuple(dict.fromkeys(event["id"] for event in kept))
        large = tuple((kind, author) for _, kind, author in sorted(read.too_large))
        reports.append(RelayReport(read.relay, read.eose, read.capped, read.error, ids, large))
    missed = tuple(r.relay for r in reports if not r.eose or r.capped)
    return RelayAnswer(tuple(events.values()), missed, tuple(reports), outboxes)


def why_not(pins: Pins, relay: str, said: str = "", waited: float = 0.0) -> str:
    """Why relay was not reached, in few words: why it was cut, else why the
    TCP connection failed, else what the connect met, waited the seconds it
    had. said is nostr-sdk's text, which a relay's answer can shape, so none
    of it is passed on."""
    cut = pins.why(relay)
    if cut is not None:
        return cut[0]
    why = pins.unreached(relay) or met(said, relay, waited)
    return f"not reached: {why}" if why else "not reached"


def met(said: str, relay: str, waited: float) -> str:
    """What a connect to relay met, from nostr-sdk's said, in words of this
    module, the standard library and rustls; empty when none fits."""
    if said == "timeout":
        return f"timed out after {waited:.2g} s"
    status = re.match(r"HTTP error: ([0-9]{3})\b", said)
    if status is not None:
        code = int(status[1])
        try:
            return f"HTTP {code} {HTTPStatus(code).phrase}"
        except ValueError:
            return f"HTTP {code}"
    if said.startswith("IO error: ") and relay.startswith("wss:"):
        # Only the name of the failure: a certificate's names are its sender's.
        for pattern, words in TLS_FAILURES:
            found = re.search(pattern, said)
            if found is not None:
                return f"TLS: {words} {found[1]}"
        return "TLS failed"
    return ""


async def try_connect(client: Client, within: datetime.timedelta) -> Callable[[Pins, str], str]:
    """Connect client's relays, and say why one of them was not reached."""
    output = await client.try_connect(within)
    failed = {str(url): why for url, why in output.failed.items()}

    def why(pins: Pins, relay: str) -> str:
        return why_not(pins, relay, failed.get(relay, ""), within.total_seconds())

    return why


def oversized(kind: int, tags: int, size: int, named: bool) -> bool:
    """An event of this kind with so many tags and bytes of JSON is past what
    is taken; named when a filter it matches names its author."""
    if named and (kind == 3 or 10_000 <= kind <= 30_003):
        return tags > MAX_LIST_TAGS or size > MAX_LIST_EVENT
    return tags > MAX_TAGS or size > MAX_EVENT


def new_client(pins: Pins) -> Client:
    """A nostr-sdk client that connects through pins, else with its defaults:
    no gossip, so it connects only to the relays added. nostr-sdk's generated
    binding leaves ClientBuilder's constructor unannotated."""
    builder = cast(Callable[[], ClientBuilder], ClientBuilder)()
    builder = builder.notification_channel_size(NOTES).proxy(pins.proxy())
    return builder.relay_limits(limits()).build()


def relay_options(pins: Pins) -> RelayOptions:
    """What each relay is added with. Options given to add_relay replace those
    nostr-sdk would take from the client, so the proxy and the limits are
    here. nostr-sdk's reconnect is off: 0.45 tells a relay's connection task
    to stop before it sets the relay's status, so a task can take that close
    for a drop and connect again after its client is shut down."""
    made = cast(Callable[[], RelayOptions], RelayOptions)()
    return made.reconnect(False).proxy(pins.proxy()).limits(limits())


async def connected(client: Client, url: RelayUrl) -> bool:
    """Whether the client holds an open connection to the relay at url."""
    relay = await client.relay(url)
    return relay is not None and relay.status() == RelayStatus.CONNECTED


def inner(timeout: float) -> float:
    """The monotonic time a call's relay work ends by: its timeout, less a
    reserve in which the call shuts its client down and answers."""
    return time.monotonic() + timeout - min(1.0, timeout / 10)


def halfway(until: float) -> float:
    """Halfway from now to until: connecting gets at most half the time left,
    so a relay that never answers still leaves time to read or send."""
    now = time.monotonic()
    return now + max(0.0, until - now) / 2


def left(until: float) -> datetime.timedelta:
    """The time left before until, never below zero."""
    return datetime.timedelta(seconds=max(0.0, until - time.monotonic()))


@dataclass(frozen=True, slots=True)
class Read:
    """What one relay sent for the filters: its events, as sent, at most each
    filter's limit; whether it sent EOSE for each, within the limit; whether
    it sent as many as a filter's limit allows; and why it failed."""

    relay: str
    events: tuple[JsonObject, ...]
    eose: bool
    capped: bool = False
    error: str | None = None
    # Cut for what it sent itself: none of its events are kept.
    dropped: bool = False
    # The id, kind and author of each event left out for its size or tags.
    too_large: frozenset[tuple[str, int, str]] = frozenset()


def joined(first: Read, then: Read) -> Read:
    """first, with what then says of the same relay's EOSE, cap and error."""
    eose = first.eose and then.eose
    capped = first.capped or then.capped
    large = first.too_large | then.too_large
    if then.dropped:
        return replace(then, too_large=large)
    error = first.error or then.error
    return replace(first, eose=eose, capped=capped, error=error, too_large=large)


class Answer:
    """What one relay sends for one REQ: the events that match its filter,
    the first limit of them kept and all counted; and how it ended, by EOSE,
    by CLOSED with any reason, or by an error nostr-sdk gives."""

    def __init__(
        self,
        sdk_filter: SdkFilter,
        limit: int,
        holds: Callable[[int], bool] = lambda tags: True,
        named: bool = False,
    ) -> None:
        self.filter = sdk_filter
        self.limit = limit
        # Whether an event of so many tags may be kept.
        self.holds = holds
        # Whether the filter names authors, as match_event() then holds to.
        self.named = named
        # Given each event left out as too large.
        self.oversize: Callable[[JsonObject], None] = lambda raw: None
        self.events: list[JsonObject] = []
        self.matched = 0
        # An event was left out for the tags it holds with those kept.
        self.full = False
        # The id, kind and author of each event left out for its size or tags.
        self.too_large: set[tuple[str, int, str]] = set()
        self.eose = False
        self.error: str | None = None
        self.end = asyncio.Event()

    def take(self, event: Event) -> None:
        """Keep an event of the filter, unless it is oversized(): it alone is
        left out, whoever sent it."""
        if not self.filter.match_event(event):
            return
        self.matched += 1
        if self.matched > self.limit:
            return
        text = event.as_json()
        raw = json.loads(text)
        if oversized(raw["kind"], len(raw["tags"]), len(text.encode()), self.named):
            self.too_large.add((raw["id"], raw["kind"], raw["pubkey"]))
            self.oversize(raw)
            return
        # A tag of many strings counts as one for each four of them.
        if self.holds(sum((len(tag) + 3) // 4 for tag in raw["tags"])):
            self.events.append(raw)
        else:
            self.full = True

    def ended(self, message: RelayMessageEnum) -> None:
        if self.end.is_set():
            return
        if isinstance(message, RelayMessageEnum.END_OF_STORED_EVENTS):
            self.eose = True
            self.end.set()
        elif isinstance(message, RelayMessageEnum.CLOSED):
            self.error = message.message or "closed with no reason"
            self.end.set()


async def listen(
    notifications: ClientNotificationStream, answers: dict[tuple[str, str], Answer]
) -> None:
    """Give each Answer the end of its REQ, EOSE or CLOSED, until the client
    is shut down."""
    while (note := await notifications.next()) is not None:
        if isinstance(note, ClientNotification.MESSAGE):
            message = note.message.as_enum()
            if isinstance(message, ENDS):
                answer = answers.get((str(note.relay_url), message.subscription_id))
                if answer is not None:
                    answer.ended(message)


async def closed(client: Client, listener: asyncio.Task[None]) -> None:
    """Shut client down and let listen() end by itself, within ENDING seconds.
    A listen() cancelled while nostr-sdk held a notification for it left that
    event in native memory for as long as the process ran: memory kept after
    a read ends early. Past ENDING, or when the call is out of time or the
    shutdown fails, listen() is cancelled all the same."""
    try:
        with suppress(TimeoutError):
            async with asyncio.timeout(ENDING):
                await client.shutdown()
                await asyncio.shield(listener)
    finally:
        listener.cancel()
        with suppress(asyncio.CancelledError):
            await listener


async def fetch(
    client: Client,
    relays: list[str],
    filters: Sequence[Filter],
    until: float,
    pins: Pins,
    answers: dict[tuple[str, str], Answer],
) -> list[Read]:
    """What each relay sends for the filters, each relay read at once, within
    until. Each filter is its own REQ, one at a time per relay, asking at
    most PAGE events; a larger limit is read back by until. Its events come
    from nostr-sdk's stream of the REQ, which loses none while an answer fits
    one page (see PAGE); its end, EOSE or CLOSED with any reason, from the
    client's notifications, which can drop a message under a flood: a relay
    whose end is lost is late. A relay that sends more than the limit is
    capped and has no EOSE; the first limit of its events are kept."""
    if not relays or not filters:
        return []
    urls = [RelayUrl.parse(url) for url in relays]
    for url in urls:
        await client.add_relay(url, opts=relay_options(pins))
    why = await try_connect(client, left(halfway(until)))
    # Kept per relay, so a read that is cut or cancelled still names them.
    large: dict[str, set[tuple[str, int, str]]] = {url: set() for url in relays}

    async def one(url: RelayUrl, name: str) -> Read:
        found: list[JsonObject] = []
        capped = False
        relay = await client.relay(url)
        if relay is None or relay.status() != RelayStatus.CONNECTED:
            return Read(name, (), False, error=why(pins, name))
        try:
            for filter in filters:
                limit = limit_of(filter)
                size = min(limit, PAGE)
                got: dict[object, JsonObject] = {}  # by id
                at = filter.until
                while True:
                    asked = replace(filter, until=at, limit=size).as_json()
                    sdk_filter = SdkFilter.from_json(json.dumps(asked))
                    sub = secrets.token_hex(8)
                    answer = answers[(str(url), sub)] = Answer(
                        sdk_filter, size, partial(pins.holds, name), bool(filter.authors)
                    )
                    target = ReqTarget.manual({url: [sdk_filter]})
                    answer.too_large = large[name]
                    stream = await client.stream_events(target, sub, left(until), EXIT_ON_EOSE())
                    while (item := await stream.next()) is not None:
                        if item.event is not None:
                            answer.take(item.event)
                        if pins.why(name) is not None:
                            return Read(name, (), False)
                        if item.error is not None and answer.error is None:
                            answer.error = item.error
                    # The stream ends at EOSE, CLOSED or until; the notification
                    # of which may come after it.
                    if answer.error is None:
                        wait = left(until).total_seconds()
                        if relay.status() != RelayStatus.CONNECTED:
                            wait = min(wait, SETTLE)
                        with suppress(TimeoutError):
                            await asyncio.wait_for(answer.end.wait(), wait)
                    new = [e for e in answer.events if e["id"] not in got]
                    got.update((e["id"], e) for e in new)
                    capped = capped or answer.full or answer.matched >= size == limit
                    failed = answer.error
                    if failed is None and relay.status() != RelayStatus.CONNECTED:
                        failed = "disconnected"
                    if failed is not None:
                        return Read(name, (*found, *got.values()), False, capped, failed)
                    if not answer.eose or answer.matched > size:
                        capped = capped or answer.matched > size
                        return Read(name, (*found, *got.values()), False, capped)
                    if size == limit:
                        break
                    if len(got) >= limit:
                        capped = True
                        break
                    if answer.matched < size:
                        break
                    # A full page of a larger limit: older events may follow.
                    # Nothing new: one second holds more than a page, and no
                    # until reaches past it.
                    if not new:
                        return Read(name, (*found, *got.values()), False, True)
                    at = min(cast(int, e["created_at"]) for e in answer.events)
                found += list(got.values())[:limit]
        except NostrSdkError as error:
            return Read(name, tuple(found), False, capped, said(error))
        return Read(name, tuple(found), True, capped)

    async def within(url: RelayUrl, name: str) -> Read:
        reading = asyncio.create_task(one(url, name))
        cutting = asyncio.create_task(pins.cut_off(name))
        try:
            # nostr-sdk's stream does not end when the connection closes.
            await asyncio.wait((reading, cutting), return_when=asyncio.FIRST_COMPLETED)
        finally:
            reading.cancel()
            cutting.cancel()
            await asyncio.gather(reading, cutting, return_exceptions=True)
        read = Read(name, (), False) if reading.cancelled() else reading.result()
        cut = pins.why(name)
        if cut is not None and not read.eose:
            read = Read(name, (), False, error=cut[0], dropped=cut[1])
        return replace(read, too_large=frozenset(large[name]))

    reads = (within(url, name) for url, name in zip(urls, relays, strict=True))
    return list(await asyncio.gather(*reads))


def limit_of(asked: Filter) -> int:
    """The limit of a filter a query has capped, which always holds one."""
    assert asked.limit is not None, "a query caps every filter"
    return asked.limit


def said(error: NostrSdkError) -> str:
    """The text of a nostr-sdk error, such as a relay's CLOSED reason, which
    the binding gives as the repr of a string."""
    text = str(error)
    try:
        found = ast.literal_eval(text)
    except ValueError, SyntaxError:
        return text
    return found if isinstance(found, str) else text


def verified(events: Iterable[JsonObject]) -> list[JsonObject]:
    """The events whose id and signature hold, in order."""
    return [event for event in events if problem(event) is None]
