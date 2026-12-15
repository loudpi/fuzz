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
holds for every connection. nostr-sdk looks the name up again itself, so a
DNS answer can change between the check and the connect: a limit written
down, not hidden. The guard is not nostr-sdk's AdmitPolicy, the first
choice: nostr-sdk 0.45.2 calls a Python AdmitPolicy from its own
threads, where it finds no event loop unless uniffi_set_event_loop sets one
for the whole process, which the library's one loop per call rules
out.

A query gives every event seen whose id and signature hold (NIP-01) and that
matches a filter asked, at most the filter's limit, and at most the cap, per
relay, each once, kind 5 included, so only the View applies withdrawals; a
report per relay tried, the guard's refusals among them; and the write relays
read for each outbox key. Each filter is its own REQ, sent with its limit.
"""

import ast
import asyncio
import datetime
import json
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import cast

from nostr_sdk import (
    Client,
    ClientBuilder,
    Event,
    NostrSdkError,
    RelayStatus,
    RelayUrl,
    ReqExitPolicy,
    SendEventTarget,
)
from nostr_sdk import Filter as SdkFilter

from ..events.nip01 import JsonObject, problem
from ..model.values import Key, RefusedError
from ..network import relay_url
from ..ports import CAP, Filter, Outcome, OutcomeStatus, RelayAnswer, RelayReport
from . import _outbox, outbound
from ._loop import run_call

# A read ends at each relay's EOSE: its stored events, no live subscription.
# nostr-sdk's generated binding leaves this constructor unannotated.
EXIT_ON_EOSE = cast(Callable[[], ReqExitPolicy], ReqExitPolicy.EXIT_ON_EOSE)
# The write relays read for one outbox key: the first of its newest list.
MAX_OUTBOX = 20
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
    """Nostr relays on nostr-sdk: the relay adapter of fuzz.Client."""

    def __init__(self, *, loopback: bool = False) -> None:
        # Whether the guard admits relays on 127.0.0.1, ::1 and the like.
        self.loopback = loopback

    def admitted(self, relays: Iterable[str], until: float) -> tuple[list[str], list[str]]:
        """The relays past the host guard, each once in its normal form, and
        those refused, as given."""
        passed: list[str] = []
        refused: list[str] = []
        for url in relays:
            normal = relay_url(url)
            try:
                if normal is None:
                    raise RefusedError("not a ws or wss relay URL")
                outbound.guard(normal, outbound.RELAY_SCHEMES, self.loopback, until)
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
        lists = Filter(kinds=(_outbox.RELAY_LIST,), authors=tuple(outbox)).capped(cap)
        if not asked:
            return RelayAnswer((), ())
        until = inner(timeout)
        reads: dict[str, Read] = {}
        given = self.tried(relays, reads, until)
        extra = self.tried(named, reads, until)
        return run_call(
            lambda: self._query(asked, given, extra, outbox, lists, reads, until),
            max(0.0, timeout),
        )

    async def _query(
        self,
        asked: list[Filter],
        given: list[str],
        extra: list[str],
        outbox: Sequence[Key],
        lists: Filter,
        reads: dict[str, Read],
        until: float,
    ) -> RelayAnswer:
        client = new_client()
        outboxes: list[tuple[Key, tuple[str, ...]]] = []
        try:
            for read in await fetch(client, given + extra, asked, until):
                reads[read.relay] = read
            if outbox:
                listed = await fetch(client, given, [lists], until)
                for read in listed:
                    reads[read.relay] = joined(reads[read.relay], read)
                write = _outbox.outboxes(e for read in listed for e in verified(read.events))
                keys = dict.fromkeys(outbox)
                outboxes = [(key, write[key][:MAX_OUTBOX]) for key in keys if key in write]
                more = self.tried((url for _, urls in outboxes for url in urls), reads, until)
                for read in await fetch(client, more, asked, until):
                    reads[read.relay] = read
        finally:
            await client.shutdown()
        events: dict[str, JsonObject] = {}
        reports = []
        for read in reads.values():
            kept = verified(read.events)
            for event in kept:
                events.setdefault(event["id"], event)
            ids = tuple(dict.fromkeys(event["id"] for event in kept))
            reports.append(RelayReport(read.relay, read.eose, read.capped, read.error, ids))
        missed = tuple(report.relay for report in reports if not report.eose)
        return RelayAnswer(tuple(events.values()), missed, tuple(reports), tuple(outboxes))

    def tried(self, relays: Iterable[str], reads: dict[str, Read], until: float) -> list[str]:
        """The relays past the host guard and not yet tried, each once in its
        normal form; each the guard refuses joins reads as such."""
        passed, refused = self.admitted(relays, until)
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
        passed, refused = self.admitted(relays, until)
        guarded = tuple(Outcome(url, "failed", "refused by the host guard") for url in refused)
        sent = run_call(lambda: self._send(signed, passed, until), max(0.0, timeout))
        return guarded + sent

    async def _send(self, signed: Event, passed: list[str], until: float) -> tuple[Outcome, ...]:
        if not passed:
            return ()
        client = new_client()
        try:
            urls = [RelayUrl.parse(name) for name in passed]
            for parsed in urls:
                await client.add_relay(parsed)
            await client.try_connect(left(halfway(until)))
            reached = [parsed for parsed in urls if await connected(client, parsed)]
            output = None
            if reached:
                target = SendEventTarget.to(reached)
                output = await client.send_event(signed, target, ok_timeout=left(until))
        finally:
            await client.shutdown()
        if output is None:
            return tuple(Outcome(name, "failed", "not reached") for name in passed)
        # nostr-sdk names a relay by its own RelayUrl; each is read back here
        # by its place among those sent to.
        accepted = {str(parsed) for parsed in output.success}
        failed = {str(parsed): reason for parsed, reason in output.failed.items()}
        outcomes = []
        sent = {str(parsed) for parsed in reached}
        for name, parsed in zip(passed, urls, strict=True):
            if str(parsed) not in sent:
                outcomes.append(Outcome(name, "failed", "not reached"))
            elif str(parsed) in accepted:
                outcomes.append(Outcome(name, "accepted", ""))
            else:
                outcomes.append(outcome(name, failed.get(str(parsed), "no answer")))
        return tuple(outcomes)


def new_client() -> Client:
    """A nostr-sdk client with its defaults: no gossip, so it connects only to
    the relays added. nostr-sdk's generated binding leaves ClientBuilder's
    constructor unannotated."""
    builder = cast(Callable[[], ClientBuilder], ClientBuilder)()
    return builder.build()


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
    """What one relay sent for the filters: its events, as sent; whether it
    sent EOSE for each; whether it gave as many as a filter's limit allows;
    and why it failed."""

    relay: str
    events: tuple[JsonObject, ...]
    eose: bool
    capped: bool = False
    error: str | None = None


def joined(first: Read, then: Read) -> Read:
    """first, with what then says of the same relay's EOSE, cap and error."""
    eose = first.eose and then.eose
    capped = first.capped or then.capped
    return replace(first, eose=eose, capped=capped, error=first.error or then.error)


async def fetch(
    client: Client, relays: list[str], filters: Sequence[Filter], until: float
) -> list[Read]:
    """What each relay sends for the filters, each with its limit, each relay
    read at once, within until. nostr-sdk ends a read at EOSE or at its
    timeout and says neither, so a relay sent EOSE when its read ends before
    until, within the limit, with the relay still connected."""
    if not relays or not filters:
        return []
    urls = [RelayUrl.parse(url) for url in relays]
    for url in urls:
        await client.add_relay(url)
    await client.try_connect(left(halfway(until)))
    asked = [(f.limit or 0, SdkFilter.from_json(json.dumps(f.as_json()))) for f in filters]

    async def one(url: RelayUrl, name: str) -> Read:
        found: list[JsonObject] = []
        capped = False
        relay = await client.relay(url)
        if relay is None or relay.status() != RelayStatus.CONNECTED:
            return Read(name, (), False, error="not reached")
        try:
            for limit, sdk_filter in asked:
                # One event past the limit is read, to tell a relay that ignores it.
                sent = await relay.fetch_events(
                    sdk_filter, left(until), EXIT_ON_EOSE(), max_events=limit + 1
                )
                ended = time.monotonic() < until and len(sent) <= limit
                matching = [event for event in sent if sdk_filter.match_event(event)]
                found += [json.loads(event.as_json()) for event in matching[:limit]]
                capped = capped or len(matching) >= limit
                if not ended:
                    return Read(name, tuple(found), False, capped)
                if relay.status() != RelayStatus.CONNECTED:
                    return Read(name, tuple(found), False, capped, "disconnected")
        except NostrSdkError as error:
            return Read(name, tuple(found), False, capped, said(error))
        return Read(name, tuple(found), True, capped)

    reads = (one(url, name) for url, name in zip(urls, relays, strict=True))
    return list(await asyncio.gather(*reads))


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
