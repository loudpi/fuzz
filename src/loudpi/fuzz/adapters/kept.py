"""The kept loop on relays: one thread, fuzz-kept, runs one asyncio.Runner
and one nostr-sdk client for as long as the loop runs, follows items on
each relay and keeps the store current with them.

- Each relay has its own task. It connects the relay itself, nostr-sdk's
  reconnect off, after the host guard passes it: at once, then after a drop
  or failure FIRST_RETRY seconds, doubling to LAST_RETRY until the relay is
  caught up again. It reads the relay's NIP-11 max_subscriptions and
  supported_nips once, again at the next connect when the fetch fails or a
  day went by.
- The items followed on a relay are merged into live REQs, limit 1, within
  the REQ budget (adapters._reqs): limit 1, since nostr-rs-relay 0.10.0
  sends no EOSE for a REQ whose filters all have limit 0, and a REQ counts
  as open once its EOSE comes. Each brings at most one stored event per
  filter, checked and stored as any other. Items over the budget are not
  followed there: not caught up, not marked, counted in
  Status.unfollowed. A change of filters swaps one REQ at a time: the new
  one is opened and its EOSE awaited, then the old one closed; an item the
  old one held that no open REQ with its EOSE holds is caught up again. A
  new REQ with no EOSE in WAIT seconds, or CLOSED, is closed and the old
  one kept. A live REQ the relay closes is opened again and its items
  caught up. nostr-sdk sends the live REQs again on its own after each
  connect; one of them with no EOSE in WAIT seconds is opened again as one
  the relay closed.
- After each connect, for each item newly followed, and for each item that
  was in no live REQ for a time, the relay is caught up: by negentropy
  (NIP-77), direction down and dry run, against the store's items for each
  merged filter, the ids missing read 500 at a time; a relay whose NIP-11
  lists NIPs and not 77 is not asked and read by REQ; one whose negentropy
  fails once is read by REQ, and tried with negentropy again a day later. A
  relay without NIP-77 may answer the try with a NOTICE, which names no REQ:
  one NOTICE per try is taken as its answer, not as an error, when it comes
  within WAIT seconds of the NEG-OPEN, says what REFUSALS lists and the try
  fails. By REQ an item with a mark is read since its mark less MARGIN
  seconds, one with none whole, each paged back by until (_reqs.paged),
  each page stored as it comes.
- A failure of a REQ, a catch-up or the store is put in Status.error, and
  the step tried again after FIRST_RETRY seconds, doubling to LAST_RETRY
  until the relay is caught up again. A store failure on a live event puts
  its REQ's items to be caught up again. Status.error holds the relay's
  last error: a failure, a connect that failed, the reason of a CLOSED, or
  a NOTICE, which does not replace a failure since the relay was last
  caught up; Status.error_at the local time it came. Both stay once the
  relay is caught up again. Each character of an error that does not print
  is escaped, and an error cut to SAID characters. Each failure is logged
  when it differs from the one logged before, and once more after the
  relay was caught up again; a NOTICE at most once every NOTICES seconds.
  Once the loop's listener stopped, that is each relay's error.
- A mark is the local clock at the start of an item's last completed
  catch-up. While a relay stays caught up its marks move to the local clock
  once every MARKS seconds.
- Every event is checked as it comes: it must match a filter asked, its id
  and signature must hold, then Fuzz must read it (model.events.held), a
  relay list (NIP-65) and an event extra says the program names apart. One
  that Fuzz does not read goes to the store's refused table; one whose id
  or signature does not hold is dropped and not recorded, so it cannot
  keep the event with the id it claims away.

uniffi_set_event_loop is never called, and nostr-sdk is given no Python
object it would call: no database, no admit policy, no monitor. A relay's
status is read each second instead. The program's threads reach the loop
through call_soon_threadsafe and read Status under a lock.
"""

import asyncio
import datetime
import json
import logging
import secrets
import threading
import time
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import partial
from typing import cast

from nostr_sdk import (
    Client,
    ClientBuilder,
    ClientNotification,
    ClientNotificationStream,
    EventId,
    NegentropyItem,
    NostrSdkError,
    RelayMessageEnum,
    RelayOptions,
    RelayStatus,
    RelayUrl,
    ReqTarget,
    SyncDirection,
    SyncOptions,
    Timestamp,
)
from nostr_sdk import Filter as SdkFilter

from .. import keep
from ..events.nip01 import JsonObject, problem
from ..model.events import held
from ..model.values import BitcoinNetwork, FuzzError, RefusedError
from ..network import relay_url
from ..ports import CAP, Filter, Store
from . import USER_AGENT, _reqs, outbound
from ._pinned import RELAY_BYTES, Pins, limits
from .relays import ENDS, EXIT_ON_EOSE, Answer, oversized, relay_options, said

logger = logging.getLogger(__name__)

FIRST_RETRY = 5.0
LAST_RETRY = 300.0
# Seconds a since read reaches back before a mark, for clocks that differ.
MARGIN = 600
MARKS = 60.0
NEGENTROPY_AGAIN = 86400.0
SYNC_TIMEOUT = 3.0
BY_ID = 500
# Parts of the NOTICEs, in lower case, that relays without NIP-77 answer a
# NEG-OPEN with: strfry, nostr-rs-relay, nak, and a strfry that has no NEG-OPEN.
REFUSALS = ("negentropy", "could not parse command", "unknown envelope label", "unknown cmd")
# Seconds to wait for a connect, a guard, an EOSE or a REQ's stream.
WAIT = 10.0
# What a relay, and all of them, may send in each WINDOW seconds, a connection
# being open for as long as the loop runs: a first read of a publisher's whole
# history fits, and a relay that goes on sending is cut until the next window.
RELAY_PER_WINDOW = 4 * RELAY_BYTES
ALL_PER_WINDOW = 2 * RELAY_PER_WINDOW
WINDOW = 60.0
# The events of a page checked before the loop turns to its connections.
TAKE = 8
# The client's notification buffer, in messages.
NOTES = 16384
# The most characters of an error kept, and the seconds between two NOTICEs
# of a relay logged.
SAID = 200
NOTICES = 60.0
STOPPED = "the loop's listener stopped"
# nostr-sdk's generated binding leaves these constructors unannotated.
DOWN = cast(Callable[[], SyncOptions], SyncOptions)().direction(SyncDirection.DOWN).dry_run()


def plain(text: str) -> str:
    """text with each character that does not print escaped, cut to SAID
    characters."""
    found = "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)
    return found if len(found) <= SAID else found[:SAID] + "..."


@dataclass(frozen=True, slots=True)
class Status:
    """What the loop knows of one relay. caught_up: connected, every item
    followed there caught up since the last connect, and every live REQ has
    had its EOSE. last: the local time it was last caught up, None if never.
    negentropy: its last catch-up used NIP-77. unfollowed: items over its
    REQ budget. unsure: each item and second whose events paging could not
    read whole, until a negentropy catch-up reads them. error: its last
    error, such as why it is not connected, the reason of a REQ it closed or
    a NOTICE it sent, kept once it is caught up again. left: the names of
    the items over its REQ budget. error_at: the local time error came."""

    relay: str
    connected: bool = False
    caught_up: bool = False
    last: float | None = None
    negentropy: bool = False
    unfollowed: int = 0
    unsure: tuple[tuple[str, int], ...] = ()
    error: str | None = None
    left: frozenset[str] = frozenset()
    error_at: float | None = None


class Sub:
    """One live REQ: its id, its filters, the names of the items they hold,
    whether its EOSE came, the reason of a CLOSED, and the monotonic time it
    was last sent."""

    def __init__(self, filters: tuple[Filter, ...]) -> None:
        self.id = secrets.token_hex(8)
        self.filters = filters
        self.names = frozenset(_reqs.name(item) for item in _reqs.items(filters))
        self.eose = False
        self.reason: str | None = None
        self.ended = asyncio.Event()
        self.sent = time.monotonic()

    def closed(self) -> bool:
        """Whether the relay ended it without EOSE since the last connect."""
        return self.ended.is_set() and not self.eose


class Watch:
    """One relay's state, touched on the loop's thread alone."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.sdk = RelayUrl.parse(url)
        self.items: tuple[Filter, ...] = ()
        self.subscriptions: int | None = None
        self.plan = _reqs.plan((), _reqs.budget(None))
        self.live: list[Sub] = []
        self.pending: set[str] = set()
        # The items a catch-up running reads.
        self.catching: set[str] = set()
        self.up = False
        # The monotonic time its NIP-11 was last read, None if never.
        self.read_nip11: float | None = None
        # Whether its NIP-11 lists NIPs and not 77.
        self.no_nip77 = False
        self.delay = FIRST_RETRY
        self.pause = FIRST_RETRY
        self.retry = 0.0
        self.failed: float | None = None
        # The monotonic time of a NEG-OPEN that no NOTICE answered yet, and
        # the NOTICE taken as the answer, an error if the try goes on.
        self.tried: float | None = None
        self.answer: str | None = None
        self.negentropy = False
        self.unsure: dict[str, tuple[int, ...]] = {}
        self.largest = 0
        self.last: float | None = None
        self.marked = 0.0
        self.error: str | None = None
        self.error_at: float | None = None
        # The failure last logged, None once the relay is caught up again.
        self.logged: str | None = None
        # Whether error is a failure since the relay was last caught up.
        self.failing = False
        # The monotonic time a NOTICE was last logged.
        self.noticed = -NOTICES
        # Whether the relay was caught up when its status was last published.
        self.caught = False
        # Why the last catch-up read failed.
        self.unread: str | None = None
        self.wake = asyncio.Event()
        self.task: asyncio.Task[None] | None = None
        # The drop of the same relay before, which work() waits for.
        self.after: asyncio.Task[None] | None = None
        # The follow() call it serves.
        self.asked = 0

    def followed(self) -> set[str]:
        return {_reqs.name(item) for item in self.plan.followed}


def no_running_loop(what: str) -> None:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    raise RefusedError(f"the kept loop's {what} is sync: call it through asyncio.to_thread")


def sdk(filter: Filter | dict[str, object]) -> SdkFilter:
    return SdkFilter.from_json(
        json.dumps(filter.as_json() if isinstance(filter, Filter) else filter)
    )


class Loop:
    """The kept loop on relays, writing to store; events are read on chain's
    network; loopback admits relays on loopback hosts past the guard; extra
    says whether a filter the program names matches an event, which the
    store then takes whether Fuzz reads it or not. It is called on the
    loop's thread."""

    def __init__(
        self,
        store: Store,
        chain: BitcoinNetwork,
        *,
        loopback: bool = False,
        extra: Callable[[JsonObject], bool] | None = None,
    ) -> None:
        self.store = store
        self.chain = chain
        self.loopback = loopback
        self.extra = extra
        self.watches: dict[str, Watch] = {}
        # The checked addresses of the relays followed; connects go there.
        self.pins = Pins(RELAY_PER_WINDOW, ALL_PER_WINDOW, window=WINDOW)
        self.subs: dict[str, tuple[Watch, Sub]] = {}
        self.answers: dict[str, Answer] = {}
        self.seen: dict[str, Status] = {}
        # The last follow() call of each relay, under lock.
        self.asks: dict[str, int] = {}
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.done: asyncio.Event | None = None
        self.ready = threading.Event()
        self.failure: Exception | None = None
        self.listener: asyncio.Task[None] | None = None
        self.drops: dict[str, asyncio.Task[None]] = {}

    # The program's threads.

    def start(self) -> None:
        """Start the loop's thread; raise what failed if the loop did not start."""
        no_running_loop("start")
        if self.ready.is_set():
            raise RefusedError("a kept loop starts once")
        self.thread = threading.Thread(target=self.run, name="fuzz-kept", daemon=True)
        self.thread.start()
        self.ready.wait()
        if self.failure is not None:
            self.thread.join()
            self.thread = self.loop = None
            raise self.failure

    def follow(self, relay: str, filters: Sequence[Filter]) -> None:
        """Follow the filters' items on relay, in place of those followed
        there before; none stops following the relay. Its status says it is
        not caught up until the loop takes the new items."""
        url = relay_url(relay)
        if url is None:
            raise RefusedError(f"{relay!r} is not a ws or wss relay URL")
        if self.loop is None or self.thread is None:
            raise RefusedError("the kept loop is not running")
        items = _reqs.items(filters)
        with self.lock:
            asked = self.asks[url] = self.asks.get(url, 0) + 1
            if items:
                self.seen[url] = replace(self.seen.get(url, Status(url)), caught_up=False)
            else:
                self.seen.pop(url, None)
        self.loop.call_soon_threadsafe(self.followed, url, items, asked)

    def status(self) -> tuple[Status, ...]:
        with self.lock:
            return tuple(self.seen.values())

    def stop(self) -> None:
        no_running_loop("stop")
        if self.thread is None or self.loop is None or self.done is None:
            return
        self.loop.call_soon_threadsafe(self.done.set)
        self.thread.join()
        self.thread = None
        self.loop = None
        with self.lock:
            self.seen.clear()

    # The loop's thread.

    def run(self) -> None:
        with asyncio.Runner() as runner:
            runner.run(self.main())

    async def main(self) -> None:
        try:
            self.loop = asyncio.get_running_loop()
            self.done = asyncio.Event()
            await self.pins.__aenter__()
            builder = cast(Callable[[], ClientBuilder], ClientBuilder)()
            builder = builder.notification_channel_size(NOTES).proxy(self.pins.proxy())
            builder = builder.relay_limits(limits())
            self.client: Client = builder.build()
            listener = self.listener = asyncio.create_task(self.listen(self.client.notifications()))
        except Exception as error:
            self.failure = error
            return
        finally:
            self.ready.set()
        try:
            await self.done.wait()
        finally:
            tasks = [w.task for w in self.watches.values() if w.task is not None]
            tasks += self.drops.values()
            for task in (*tasks, listener):
                task.cancel()
            await asyncio.gather(*tasks, listener, return_exceptions=True)
            with suppress(NostrSdkError):
                await self.client.unsubscribe_all()
            await self.client.shutdown()
            await self.pins.__aexit__()

    def followed(self, url: str, items: tuple[Filter, ...], asked: int) -> None:
        watch = self.watches.get(url)
        if watch is None:
            if not items:
                return
            watch = self.watches[url] = Watch(url)
            watch.after = self.drops.get(url)
            watch.task = asyncio.create_task(self.work(watch))
        watch.asked = asked
        if not items:
            del self.watches[url]
            with self.lock:
                if self.asks.get(url) == asked:
                    self.seen.pop(url, None)
            task = self.drops[url] = asyncio.create_task(self.drop(watch))
            task.add_done_callback(lambda done: self.dropped(url, done))
            return
        before = watch.followed()
        watch.items = items
        self.replan(watch)
        if watch.up:
            watch.pending |= watch.followed() - before
        self.publish(watch)
        watch.wake.set()

    def dropped(self, url: str, task: asyncio.Task[None]) -> None:
        if self.drops.get(url) is task:
            del self.drops[url]

    def replan(self, watch: Watch) -> None:
        watch.plan = _reqs.plan(watch.items, _reqs.budget(watch.subscriptions))
        watch.pending &= watch.followed()
        watch.unsure = {n: s for n, s in watch.unsure.items() if n in watch.followed()}

    async def drop(self, watch: Watch) -> None:
        """Stop following watch's relay, after the drop of it before."""
        if watch.after is not None:
            await asyncio.wait([watch.after])
        if watch.task is not None:
            watch.task.cancel()
            with suppress(asyncio.CancelledError):
                await watch.task
        for id in [id for id, (w, _) in self.subs.items() if w is watch]:
            del self.subs[id]
        with suppress(NostrSdkError):
            await self.client.remove_relay(watch.sdk, force=True)

    async def listen(self, notes: ClientNotificationStream) -> None:
        while (note := await notes.next()) is not None:
            if isinstance(note, ClientNotification.MESSAGE):
                message = note.message.as_enum()
                if isinstance(message, RelayMessageEnum.NOTICE):
                    self.notice(str(note.relay_url), message.message)
                else:
                    self.heard(message)

    def notice(self, url: str, text: str) -> None:
        """A NOTICE of a relay followed: the answer to a negentropy try, or
        its error when it had no failure since it was last caught up, logged
        at most once every NOTICES seconds."""
        for watch in self.watches.values():
            if str(watch.sdk) == url:
                if (
                    watch.tried is not None
                    and time.monotonic() - watch.tried <= WAIT
                    and any(part in text.lower() for part in REFUSALS)
                ):
                    watch.tried, watch.answer = None, text
                    continue
                error = plain(f"NOTICE: {text}")
                if self.stopped():
                    self.note(watch, STOPPED)
                elif not watch.failing:
                    watch.error, watch.error_at = error, time.time()
                if time.monotonic() - watch.noticed >= NOTICES:
                    watch.noticed = time.monotonic()
                    logger.warning("kept: %s: %s", watch.url, error)
                self.publish(watch)

    def note(self, watch: Watch, error: str) -> None:
        """A failure, the relay's error, logged when it differs from the one
        logged since the relay was last caught up. Once the listener stopped,
        that stays the error."""
        if self.stopped():
            if watch.error == STOPPED:
                return
            error = STOPPED
        elif (cut := self.pins.why(watch.url)) is not None:
            error = cut[0]
        error = plain(error)
        watch.error, watch.error_at, watch.failing = error, time.time(), True
        if error != watch.logged:
            watch.logged = error
            logger.warning("kept: %s: %s", watch.url, error)

    def options(self) -> RelayOptions:
        """What each relay is added with."""
        return relay_options(self.pins)

    def stopped(self) -> bool:
        return self.listener is not None and self.listener.done()

    def heard(self, message: RelayMessageEnum) -> None:
        """One message of a relay: an event of a live REQ, or the end of a
        REQ, live or read."""
        if isinstance(message, RelayMessageEnum.EVENT_MSG):
            found = self.subs.get(message.subscription_id)
            if found is None:
                return
            watch, sub = found
            try:
                self.take([json.loads(message.event.as_json())], sub.filters)
            except Exception as error:
                logger.exception("kept: a live event of %s was not stored", watch.url)
                self.note(watch, said(error) if isinstance(error, NostrSdkError) else repr(error))
                if watch.up:
                    watch.pending |= sub.names & watch.followed()
                watch.wake.set()
        elif isinstance(message, ENDS):
            found = self.subs.get(message.subscription_id)
            if found is not None:
                watch, sub = found
                sub.eose = isinstance(message, RelayMessageEnum.END_OF_STORED_EVENTS)
                if isinstance(message, RelayMessageEnum.CLOSED):
                    sub.reason = message.message or "closed with no reason"
                    if sub in watch.live and watch.up:
                        self.note(watch, f"a live REQ was closed: {sub.reason}")
                        watch.pending |= sub.names & watch.followed()
                sub.ended.set()
                watch.wake.set()
            answer = self.answers.get(message.subscription_id)
            if answer is not None:
                answer.ended(message)

    def take(self, raws: Sequence[JsonObject], filters: Sequence[Filter]) -> None:
        """Check each event and give the store those it keeps."""
        good: list[JsonObject] = []
        refused = []
        for raw in raws:
            if problem(raw) is not None or not any(keep.matches(f, raw) for f in filters):
                continue
            # Kept as refused, so negentropy does not ask for them again.
            text = json.dumps(raw, separators=(",", ":"), ensure_ascii=False)
            named = any(f.authors and keep.matches(f, raw) for f in filters)
            if oversized(raw["kind"], len(raw["tags"]), len(text.encode()), named):
                refused.append(replace(keep.entry(raw), too_large=True))
            elif not keep.names_asked(raw, filters, self.chain):
                refused.append(keep.entry(raw))
            elif (
                raw["kind"] == keep.RELAY_LIST
                or (self.extra is not None and self.extra(raw))
                or held(raw, self.chain) is not None
            ):
                good.append(raw)
            else:
                refused.append(keep.entry(raw))
        if refused:
            self.store.refuse(refused)
        if good:
            self.store.add(good)

    async def rest(self, watch: Watch, seconds: float) -> None:
        with suppress(TimeoutError):
            await asyncio.wait_for(watch.wake.wait(), seconds)
        watch.wake.clear()

    async def fail(self, watch: Watch, error: str) -> None:
        """Put error in the status, and rest before the next try, longer
        each time until the relay is caught up."""
        self.note(watch, error)
        self.publish(watch)
        seconds, watch.pause = watch.pause, min(watch.pause * 2, LAST_RETRY)
        watch.wake.clear()
        await self.rest(watch, seconds)

    async def work(self, watch: Watch) -> None:
        if watch.after is not None:
            await asyncio.wait([watch.after])
        while True:
            self.publish(watch)
            try:
                await self.step(watch)
            except Exception as error:
                if isinstance(error, NostrSdkError):
                    text = said(error)
                else:
                    logger.exception("kept: a step on %s failed", watch.url)
                    text = repr(error)
                if watch.up:
                    watch.pending = watch.followed()
                await self.fail(watch, text)

    async def step(self, watch: Watch) -> None:
        """One step of a relay's task: connect, swap a REQ, catch up, or mark."""
        if not await self.connect(watch) or await self.swap(watch):
            return
        if watch.pending and not await self.catch_up(watch):
            why = watch.unread or "a catch-up read was not answered whole"
            await self.fail(watch, why)
            return
        if self.caught_up(watch):
            watch.last = time.time()
            watch.delay, watch.pause = FIRST_RETRY, FIRST_RETRY
            if time.monotonic() - watch.marked >= MARKS:
                self.store.mark(watch.url, sorted(watch.followed()), int(watch.last))
                watch.marked = time.monotonic()
        self.publish(watch)
        await self.rest(watch, 1.0)

    def caught_up(self, watch: Watch) -> bool:
        live = [sub.filters for sub in watch.live]
        eose = all(sub.eose for sub in watch.live)
        return (
            self.listener is not None
            and not self.stopped()
            and watch.up
            and not (watch.pending or watch.catching)
            and live == list(watch.plan.reqs)
            and eose
        )

    def publish(self, watch: Watch) -> None:
        unsure = tuple((n, s) for n, seconds in watch.unsure.items() for s in seconds)
        if self.stopped():
            self.note(watch, STOPPED)
        caught = self.caught_up(watch)
        if caught:
            watch.failing = False
            if not watch.caught:
                watch.logged = None
        watch.caught = caught
        found = Status(
            watch.url,
            watch.up,
            caught,
            watch.last,
            watch.negentropy,
            len(watch.plan.left),
            unsure,
            watch.error,
            frozenset(_reqs.name(item) for item in watch.plan.left),
            watch.error_at,
        )
        with self.lock:
            if self.asks.get(watch.url) == watch.asked and self.watches.get(watch.url) is watch:
                self.seen[watch.url] = found

    async def connected(self, watch: Watch) -> bool:
        relay = await self.client.relay(watch.sdk)
        return relay is not None and relay.status() == RelayStatus.CONNECTED

    async def connect(self, watch: Watch) -> bool:
        """Whether the relay is connected, connecting it when its retry is due."""
        if await self.connected(watch):
            return True
        if watch.up:
            watch.up, watch.tried = False, None
            self.note(watch, "disconnected")
            watch.retry = time.monotonic() + watch.delay
            for sub in watch.live:
                sub.eose = False
                sub.ended.clear()
        wait = watch.retry - time.monotonic()
        if wait > 0:
            await self.rest(watch, min(wait, 1.0))
            return False
        watch.retry = time.monotonic() + watch.delay
        watch.delay = min(watch.delay * 2, LAST_RETRY)
        try:
            until = time.monotonic() + WAIT
            args = (watch.url, outbound.RELAY_SCHEMES, self.loopback, until)
            self.pins.pin(await asyncio.to_thread(outbound.guard, *args))
        except RefusedError, outbound.OutOfTimeError:
            self.note(watch, "refused by the host guard")
            return False
        if await self.client.relay(watch.sdk) is None:
            await self.client.add_relay(watch.sdk, opts=self.options())
        with suppress(NostrSdkError):
            await self.client.connect_relay(watch.sdk)
        end = time.monotonic() + WAIT
        while not await self.connected(watch) and time.monotonic() < end:
            await asyncio.sleep(0.05)
        if not await self.connected(watch):
            self.note(watch, "not reached")
            return False
        watch.up = True
        for sub in watch.live:
            sub.sent = time.monotonic()
        read = watch.read_nip11
        if read is None or time.monotonic() - read > NEGENTROPY_AGAIN:
            await self.nip11(watch)
        watch.pending = watch.followed()
        return True

    async def nip11(self, watch: Watch) -> None:
        """The relay's max_subscriptions from its NIP-11 document, and whether
        the document lists NIPs and not 77, read once it is fetched."""
        url = "http" + watch.url[2:]
        accept = {"Accept": "application/nostr+json"}
        try:
            response = await asyncio.to_thread(
                outbound.fetch, url, loopback=self.loopback, headers=accept, agent=USER_AGENT
            )
        except FuzzError:
            return
        watch.read_nip11 = time.monotonic()
        try:
            document = json.loads(response.body)
        except ValueError:
            return
        nips = document.get("supported_nips") if isinstance(document, dict) else None
        watch.no_nip77 = isinstance(nips, list) and bool(nips) and "77" not in map(str, nips)
        try:
            found = document["limitation"]["max_subscriptions"]
        except KeyError, TypeError:
            return
        if type(found) is int and found > 0:
            watch.subscriptions = found
            self.replan(watch)

    async def swap(self, watch: Watch) -> bool:
        """Swap one live REQ that differs from the plan, or that the relay
        closed, or that had no EOSE in WAIT seconds since it was sent again;
        whether one was, or failed."""
        for sub in watch.live:
            if not (sub.eose or sub.ended.is_set()) and time.monotonic() - sub.sent > WAIT:
                sub.reason = f"no EOSE in {WAIT} s"
                self.note(watch, f"a live REQ sent again was not opened: {sub.reason}")
                sub.ended.set()
        wanted = watch.plan.reqs
        for n in range(max(len(wanted), len(watch.live))):
            want = wanted[n] if n < len(wanted) else None
            have = watch.live[n] if n < len(watch.live) else None
            if have is not None and want is not None and have.filters == want:
                if not have.closed():
                    continue
            if want is not None:
                new = await self.open(watch, want)
                if new is None:
                    return True
                if have is None:
                    watch.live.append(new)
                else:
                    watch.live[n] = new
            else:
                del watch.live[n]
            if have is not None:
                await self.close(watch, have)
            return True
        return False

    async def open(self, watch: Watch, filters: tuple[Filter, ...]) -> Sub | None:
        """A live REQ of filters that had its EOSE; None when it had none in
        WAIT seconds, or was CLOSED, and is closed."""
        new = Sub(filters)
        self.subs[new.id] = (watch, new)
        target = ReqTarget.manual({watch.sdk: [sdk(_reqs.live(f)) for f in filters]})
        try:
            await self.client.subscribe(target, new.id)
            with suppress(TimeoutError):
                await asyncio.wait_for(new.ended.wait(), WAIT)
        except NostrSdkError as error:
            new.reason = said(error)
        if new.eose:
            return new
        self.subs.pop(new.id, None)
        with suppress(NostrSdkError):
            await self.client.unsubscribe(new.id)
        reason = f"no EOSE in {WAIT} s" if new.reason is None else new.reason
        await self.fail(watch, f"a live REQ was not opened: {reason}")
        return None

    async def close(self, watch: Watch, old: Sub) -> None:
        """Close old, its items to be caught up when the relay closed it,
        or when no open REQ with its EOSE holds them."""
        self.subs.pop(old.id, None)
        held = frozenset[str]().union(*(sub.names for sub in watch.live if sub.eose))
        if watch.up:
            lost = old.names if old.closed() else old.names - held
            watch.pending |= lost & watch.followed()
        with suppress(NostrSdkError):
            await self.client.unsubscribe(old.id)

    async def catch_up(self, watch: Watch) -> bool:
        """Catch up the pending items; whether every one was. An item put to
        be caught up while it runs stays pending."""
        names, watch.pending = watch.pending, set()
        watch.catching = names
        watch.unread = None
        try:
            chosen = [item for item in watch.plan.followed if _reqs.name(item) in names]
            start = int(time.time())
            done = None
            failed = watch.failed
            due = failed is None or time.monotonic() - failed > NEGENTROPY_AGAIN
            if due and not watch.no_nip77:
                done = await self.negentropy(watch, chosen)
            missed = names if done is False else set[str]()
            if done is None:
                missed = names - await self.by_req(watch, chosen)
            if missed:
                watch.pending |= missed & watch.followed()
                if names - missed:
                    self.store.mark(watch.url, sorted(names - missed), start)
                return False
            watch.negentropy = bool(done)
            if done:
                for name in names:
                    watch.unsure.pop(name, None)
            self.store.mark(watch.url, sorted(names), start)
            watch.marked = time.monotonic()
            return True
        finally:
            watch.catching = set()

    async def negentropy(self, watch: Watch, chosen: Sequence[Filter]) -> bool | None:
        """True when NIP-77 caught the items up, None when the relay does not
        answer it, False when the relay dropped or a read failed."""
        relay = await self.client.relay(watch.sdk)
        if relay is None:
            return False
        timeout = datetime.timedelta(seconds=SYNC_TIMEOUT)
        options = DOWN.initial_timeout(timeout)
        for filter in _reqs.merged(chosen):
            known = [
                NegentropyItem(id=EventId.parse(id), timestamp=Timestamp.from_secs(at))
                for id, at in self.store.items([filter])
            ]
            watch.tried, watch.answer = time.monotonic(), None
            try:
                summary = await relay.sync(sdk(filter), known, options)
            except NostrSdkError:
                if not await self.connected(watch):
                    self.not_refused(watch)
                    return False
                watch.failed = time.monotonic()
                return None
            self.not_refused(watch)
            missing = [id.to_hex() for id in summary.remote]
            for at in range(0, len(missing), BY_ID):
                ids = tuple(missing[at : at + BY_ID])
                if await self.page(watch, filter, replace(filter, ids=ids, limit=len(ids))) is None:
                    return False
        watch.failed = None
        return True

    def not_refused(self, watch: Watch) -> None:
        """The relay did not refuse the negentropy try: a NOTICE taken as its
        answer is an error."""
        text, watch.tried, watch.answer = watch.answer, None, None
        if text is not None:
            self.notice(str(watch.sdk), text)

    async def by_req(self, watch: Watch, chosen: Sequence[Filter]) -> set[str]:
        """Read the items by REQ: since each mark less MARGIN, or whole. The
        seconds paging names unsure are added to those each item has. The
        names of the items read: a filter that fails stops no other, and
        those by key, which only that key can fill, are read first."""
        marks = self.store.marks(watch.url)
        bands: dict[int | None, list[Filter]] = {}
        for item in chosen:
            mark = marks.get(_reqs.name(item))
            bands.setdefault(None if mark is None else max(0, mark - MARGIN), []).append(item)
        reads = [
            (since, filter, held_items)
            for since, items in bands.items()
            for filter, held_items in _reqs.groups(items)
        ]
        read: set[str] = set()
        for since, filter, held_items in sorted(reads, key=lambda one: bool(one[1].tags)):
            ask = partial(self.page, watch, filter)
            found = await _reqs.paged(ask, replace(filter, since=since), None, watch.largest)
            if found is None:
                continue
            watch.largest = found.largest
            for item in held_items:
                name = _reqs.name(item)
                read.add(name)
                unsure = {*watch.unsure.get(name, ()), *found.unsure}
                if unsure:
                    watch.unsure[name] = tuple(sorted(unsure, reverse=True))
        return read

    async def page(self, watch: Watch, filter: Filter, asked: Filter) -> list[JsonObject] | None:
        """One REQ to the relay, the events of filter among its answer stored
        as they come; the id and created_at of each."""
        seen: list[JsonObject] = []

        def keep_them(events: list[JsonObject]) -> None:
            seen.extend({"id": e["id"], "created_at": e["created_at"]} for e in events)
            self.take(events, [filter])

        return seen if await self.ask(watch, asked, keep_them) is not None else None

    async def ask(
        self,
        watch: Watch,
        filter: Filter,
        sink: Callable[[list[JsonObject]], None] | None = None,
    ) -> list[JsonObject] | None:
        """The events one REQ to the relay gives, or None when it gave no
        EOSE in time, sent CLOSED, or dropped. With sink, the events go to it
        TAKE at a time as they come, also from a read that fails, and none is
        returned."""
        asked = sdk(filter)
        limit = filter.limit or CAP
        id = secrets.token_hex(8)
        answer = self.answers[id] = Answer(asked, limit, named=bool(filter.authors))
        # take() records it refused, once its signature holds.
        answer.oversize = lambda raw: self.take([raw], [filter])

        def pour(least: int) -> None:
            if sink is not None and len(answer.events) >= least:
                sink(answer.events)
                answer.events = []

        try:
            target = ReqTarget.manual({watch.sdk: [asked]})
            wait = datetime.timedelta(seconds=WAIT)
            stream = await self.client.stream_events(target, id, wait, EXIT_ON_EOSE())
            while (item := await stream.next()) is not None:
                if item.event is not None:
                    answer.take(item.event)
                    if sink is not None and len(answer.events) >= TAKE:
                        pour(TAKE)
                        # The relays' connections run on this loop.
                        await asyncio.sleep(0)
                if self.pins.why(watch.url) is not None:
                    break
                if item.error is not None and answer.error is None:
                    answer.error = item.error
            if answer.error is None:
                with suppress(TimeoutError):
                    await asyncio.wait_for(answer.end.wait(), WAIT)
        except NostrSdkError as error:
            watch.unread = f"a catch-up read failed: {said(error)}"
            return None
        finally:
            del self.answers[id]
            pour(1)
        if (cut := self.pins.why(watch.url)) is not None:
            watch.unread = cut[0]
            return None
        if answer.eose and answer.matched <= limit and await self.connected(watch):
            return answer.events
        if answer.error is not None:
            watch.unread = f"a catch-up read ended: {answer.error}"
        elif not answer.eose:
            watch.unread = f"a catch-up read had no EOSE in {WAIT} s"
        elif answer.matched > limit:
            watch.unread = f"a catch-up read gave more than its limit, {limit}"
        else:
            watch.unread = "disconnected during a catch-up read"
        return None
