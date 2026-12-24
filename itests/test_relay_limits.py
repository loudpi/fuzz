"""What a relay may send: a byte budget per relay and per query, a largest
event and a largest number of tags. A relay past one is dropped and named; the
other relays still count. Each relay here is a WebSocket server on 127.0.0.1
that sends the events it is given."""

import asyncio
import ctypes
import datetime
import json
import subprocess
import sys
import threading
import time
import unittest
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from itertools import count
from pathlib import Path
from typing import cast
from unittest import mock

from nostr_sdk import (
    Client,
    Event,
    EventBuilder,
    Keys,
    Kind,
    RelayUrl,
    ReqTarget,
    Tag,
    Timestamp,
)
from nostr_sdk import Filter as SdkFilter
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz.adapters import kept
from loudpi.fuzz.adapters._pinned import LIGHT_TAGS, QUERY_BYTES, RELAY_BYTES, RELAY_TAGS
from loudpi.fuzz.adapters.relays import (
    EXIT_ON_EOSE,
    MAX_EVENT,
    MAX_LIST_EVENT,
    MAX_LIST_TAGS,
    MAX_TAGS,
    PAGE,
    Answer,
    NostrRelays,
)
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.values import Key as PublicKey
from loudpi.fuzz.model.values import RefusedError
from loudpi.fuzz.ports import Filter, Follows, RelayAnswer

KEYS = Keys.generate()
AUTHOR = PublicKey(KEYS.public_key().to_hex())
WANTED = Filter(kinds=(1,), authors=(AUTHOR,))


def event(size: int = 1, tags: int = 0, n: int = 0) -> str:
    content = f"{n:08d}" + "x" * size
    builder = EventBuilder(Kind(1), content).tags([Tag.parse(["t", str(i)]) for i in range(tags)])
    return builder.finalize(KEYS).as_json()


def publication(more: int) -> str:
    """A publication of a file, with more tags beside its d."""
    tags = [["d", f"{more:064x}"], *(["t", str(i)] for i in range(more))]
    builder = EventBuilder(Kind(fuzz.PUBLICATION_KIND), "").tags([Tag.parse(t) for t in tags])
    return builder.finalize(KEYS).as_json()


class Hostile:
    """One relay: the events it answers a REQ with, again and again when
    endless, and the extensions each client offered it."""

    def __init__(
        self, events: Sequence[str], endless: bool = False, quiet_live: bool = False
    ) -> None:
        # With quiet_live, a live REQ (limit 1) gets its EOSE and no event.
        self.quiet_live = quiet_live
        self.events = events
        self.endless = endless
        self.offered: list[str | None] = []

    async def serve(self, socket: ServerConnection) -> None:
        assert socket.request is not None
        self.offered.append(socket.request.headers.get("Sec-WebSocket-Extensions"))
        try:
            async for message in socket:
                asked = json.loads(message)
                if asked[0] != "REQ":
                    continue
                name = json.dumps(asked[1])
                if self.quiet_live and all(f.get("limit") == 1 for f in asked[2:]):
                    await socket.send(f'["EOSE",{name}]')
                    continue
                for n in count():
                    if not self.endless and n == len(self.events):
                        break
                    await socket.send(f'["EVENT",{name},{self.events[n % len(self.events)]}]')
                await socket.send(f'["EOSE",{name}]')
        except ConnectionClosed:
            pass


class Honest(Hostile):
    """One relay that keeps to a REQ's until and limit, newest first; per_second
    events to each second."""

    def __init__(self, total: int, per_second: int = 3) -> None:
        self.stored = []
        for n in range(total):
            at = 1_700_000_000 + n // per_second
            builder = EventBuilder(Kind(1), f"{n:08d}").custom_created_at(Timestamp.from_secs(at))
            self.stored.append((at, builder.finalize(KEYS).as_json()))
        self.stored.reverse()
        super().__init__([])
        self.asked: list[dict[str, int]] = []

    async def serve(self, socket: ServerConnection) -> None:
        try:
            async for message in socket:
                asked = json.loads(message)
                if asked[0] != "REQ":
                    continue
                name = json.dumps(asked[1])
                wanted = asked[2]
                self.asked.append(wanted)
                until = wanted.get("until", 1 << 62)
                page = [raw for at, raw in self.stored if at <= until][: wanted["limit"]]
                for raw in page:
                    await socket.send(f'["EVENT",{name},{raw}]')
                await socket.send(f'["EOSE",{name}]')
        except ConnectionClosed:
            pass


def listed(kind: int, size: int = 0, tags: int = 0) -> str:
    """An event of kind with tags t tags, its JSON size bytes when size is given."""
    made = [Tag.parse(["t", str(i)]) for i in range(tags)]
    if kind >= 30_000:
        made.append(Tag.parse(["d", ""]))
    built = EventBuilder(Kind(kind), "").tags(made).finalize(KEYS).as_json()
    if not size:
        return built
    content = "x" * (size - len(built.encode()))
    return EventBuilder(Kind(kind), content).tags(made).finalize(KEYS).as_json()


def large(urls: Sequence[str], cap: int) -> RelayAnswer:
    """A query of up to cap events, its reader taking a millisecond for each."""
    take = Answer.take

    def slow(self: Answer, found: Event) -> None:
        time.sleep(0.001)
        take(self, found)

    with mock.patch.object(Answer, "take", slow):
        return NostrRelays(loopback=True).query([WANTED], urls, outbox=(), timeout=60.0, cap=cap)


@contextmanager
def relays(*hostiles: Hostile) -> Iterator[list[str]]:
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()

    async def start() -> list[Server]:
        return [await serve(h.serve, "127.0.0.1", 0, max_size=None) for h in hostiles]

    async def stop(servers: list[Server]) -> None:
        for server in servers:
            server.close()
            await server.wait_closed()

    servers = asyncio.run_coroutine_threadsafe(start(), loop).result(10)
    try:
        yield [f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}" for s in servers]
    finally:
        asyncio.run_coroutine_threadsafe(stop(servers), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
        loop.close()


def query(urls: Sequence[str], timeout: float = 20.0) -> RelayAnswer:
    return NostrRelays(loopback=True).query([WANTED], urls, outbox=(), timeout=timeout)


def held(answer: RelayAnswer) -> int:
    return sum(len(json.dumps(e)) for e in answer.events)


# The memory ten clients of a read hold, built in a process of their own, so
# that no memory freed before is taken again.
TEN_CLIENTS = """
import asyncio
from pathlib import Path

from loudpi.fuzz.adapters._pinned import Pins
from loudpi.fuzz.adapters.relays import new_client


def resident() -> int:
    lines = Path("/proc/self/status").read_text().splitlines()
    return next(int(line.split()[1]) * 1024 for line in lines if line.startswith("VmRSS:"))


async def main() -> None:
    async with Pins() as pins:
        before = resident()
        made = [new_client(pins) for _ in range(10)]
        print(resident() - before)
        for client in made:
            await client.shutdown()


asyncio.run(main())
"""


# The native memory still in use after calls of relays cut mid-answer, in a
# process of its own; the relays' URLs are its arguments. glibc's own count.
CUT_CALLS = """
import ctypes
import gc
import sys
import time

from loudpi.fuzz.adapters.relays import NostrRelays
from loudpi.fuzz.ports import Filter


class Info(ctypes.Structure):
    _fields_ = [(f"f{n}", ctypes.c_size_t) for n in range(10)]


libc = ctypes.CDLL(None)
libc.mallinfo2.restype = Info


def in_use() -> int:
    gc.collect()
    libc.malloc_trim(0)
    info = libc.mallinfo2()
    return info.f4 + info.f7  # hblkhd and uordblks


def call() -> None:
    answer = NostrRelays(loopback=True).query(
        [Filter(kinds=(1,))], sys.argv[1:], outbox=(), timeout=20.0
    )
    assert all("more than" in (report.error or "") for report in answer.reports), answer.reports


for _ in range(5):
    call()
before = in_use()
for _ in range(40):
    call()
time.sleep(2)
print(in_use() - before)
"""


def glibc() -> bool:
    return hasattr(ctypes.CDLL(None), "mallinfo2")


class Memory(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux" and glibc(), "reads glibc's count")
    def test_calls_of_relays_cut_mid_answer_keep_no_memory(self) -> None:
        # One tag of many short strings, each its own allocation in nostr-sdk.
        tag = Tag.parse(["z"] + ["\u0100"] * 12_000)
        events = [
            EventBuilder(Kind(1), str(n)).tags([tag]).finalize(KEYS).as_json() for n in range(40)
        ]
        with relays(*(Hostile(events) for _ in range(4))) as urls:
            ran = subprocess.run(
                [sys.executable, "-c", CUT_CALLS, *urls],
                capture_output=True,
                text=True,
                check=True,
                timeout=300,
            )
        # A call that keeps one parsed event keeps over 600 KiB.
        self.assertLess(int(ran.stdout), 10 * 1024 * 1024)

    @unittest.skipUnless(Path("/proc/self/status").exists(), "reads /proc")
    def test_a_client_of_a_read_takes_little_memory(self) -> None:
        ran = subprocess.run(
            [sys.executable, "-c", TEN_CLIENTS], capture_output=True, text=True, check=True
        )
        self.assertLess(int(ran.stdout), 40 * 1024 * 1024)


class LargeAnswers(unittest.TestCase):
    def test_eight_relays_at_the_cap_come_whole(self) -> None:
        events = [event(n=n) for n in range(500)]
        with relays(*[Hostile(events) for _ in range(8)]) as urls:
            answer = query(urls)
        self.assertEqual([(r.eose, len(r.ids)) for r in answer.reports], [(True, 500)] * 8)
        self.assertEqual(len(answer.events), 500)

    def test_a_relay_that_is_not_whole_says_so(self) -> None:
        # More relays at once than the buffer is sized for: an end may be
        # lost, and then its relay has no EOSE.
        events = [event(n=n) for n in range(500)]
        with relays(*[Hostile(events) for _ in range(24)]) as urls:
            answer = query(urls)
        for report in answer.reports:
            if report.eose:
                self.assertEqual(len(report.ids), 500)
            else:
                self.assertIn(report.relay, answer.missed)

    def test_an_answer_past_the_cap_is_reported_cut(self) -> None:
        with relays(Hostile([event(n=n) for n in range(1500)])) as urls:
            answer = query(urls)
        (report,) = answer.reports
        self.assertEqual((report.eose, report.capped, len(report.ids)), (False, True, 500))
        self.assertEqual(answer.missed, tuple(urls))


class LargeLimits(unittest.TestCase):
    def test_a_slow_reader_gets_a_large_limit_whole(self) -> None:
        relay = Honest(3000)
        with relays(relay) as urls:
            answer = large(urls, 5000)
        (report,) = answer.reports
        self.assertEqual((report.eose, report.capped, len(report.ids)), (True, False, 3000))
        self.assertEqual({f["limit"] for f in relay.asked}, {PAGE})

    def test_a_large_limit_is_reached_page_by_page(self) -> None:
        with relays(Honest(2500)) as urls:
            answer = large(urls, 2000)
        (report,) = answer.reports
        self.assertEqual((report.eose, report.capped, len(report.ids)), (True, True, 2000))

    def test_more_than_a_page_in_one_second_is_not_whole(self) -> None:
        with relays(Honest(1500, per_second=1500)) as urls:
            answer = large(urls, 5000)
        (report,) = answer.reports
        self.assertEqual((report.eose, report.capped, len(report.ids)), (False, True, PAGE))

    def test_a_relay_past_the_limit_of_a_page_is_not_whole(self) -> None:
        with relays(Hostile([event(n=n) for n in range(4000)])) as urls:
            answer = large(urls, 5000)
        (report,) = answer.reports
        self.assertEqual((report.eose, report.capped), (False, True))

    def test_nostr_sdk_ends_a_lagged_stream_as_whole(self) -> None:
        # What PAGE is for, with nostr-sdk alone: one REQ, 3000 events and
        # EOSE, a reader that pauses at each. Some are lost, the stream ends
        # and no error says so. When this fails, PAGE may go.
        sent = 3000

        async def read(url: RelayUrl) -> tuple[int, list[str]]:
            client = cast(Callable[[], Client], Client)()
            await client.add_relay(url)
            await client.try_connect(datetime.timedelta(seconds=5))
            target = ReqTarget.manual({url: [SdkFilter.from_json("{}")]})
            stream = await client.stream_events(
                target, "one", datetime.timedelta(seconds=60), EXIT_ON_EOSE()
            )
            got, errors = 0, []
            while (item := await stream.next()) is not None:
                got += item.event is not None
                if item.error is not None:
                    errors.append(item.error)
                await asyncio.sleep(0.002)
            await client.shutdown()
            return got, errors

        with relays(Hostile([event(n=n) for n in range(sent)])) as urls:
            got, errors = asyncio.run(read(RelayUrl.parse(urls[0])))
        self.assertLess(got, sent)
        self.assertEqual(errors, [])


class Limits(unittest.TestCase):
    def assert_dropped(self, bad: Hostile, why: str) -> None:
        """bad is dropped and named for why, and the relay beside it counts."""
        good = Hostile([event(n=1)])
        with relays(bad, good) as (bad_url, good_url):
            answer = query([bad_url, good_url])
        reports = {r.relay: r for r in answer.reports}
        self.assertEqual(answer.missed, (bad_url,))
        self.assertIn(why, reports[bad_url].error or "")
        self.assertEqual(reports[bad_url].ids, ())
        self.assertEqual(len(answer.events), 1)
        self.assertTrue(reports[good_url].eose)

    def test_one_event_past_a_limit_costs_only_itself_and_is_said(self) -> None:
        empty = len(event(0, n=2).encode())
        over = event(MAX_EVENT + 1 - empty, n=2)
        self.assertEqual(len(over.encode()), MAX_EVENT + 1)
        for large in (over, event(tags=MAX_TAGS + 1, n=3)):
            with relays(Hostile([large, event(n=1)])) as urls:
                answer = query(urls)
            (report,) = answer.reports
            self.assertEqual(len(answer.events), 1)
            self.assertEqual(report.too_large, ((1, KEYS.public_key().to_hex()),))
            self.assertTrue(report.eose)
            self.assertFalse(report.capped)
            self.assertEqual(answer.missed, ())

    def test_a_strangers_large_event_tagging_a_key_is_said_and_nothing_is_missed(self) -> None:
        stranger = Keys.generate()
        tags = [Tag.parse(["p", KEYS.public_key().to_hex()])]
        tags += [Tag.parse(["t", str(i)]) for i in range(MAX_TAGS)]
        large = EventBuilder(Kind(1), "large").tags(tags).finalize(stranger).as_json()
        tagging = Filter(kinds=(1,), tags=(("p", (KEYS.public_key().to_hex(),)),))
        with relays(Hostile([large])) as urls:
            answer = NostrRelays(loopback=True).query([tagging], urls, outbox=(), timeout=20.0)
        self.assertEqual(answer.missed, ())
        self.assertEqual(answer.reports[0].too_large, ((1, stranger.public_key().to_hex()),))

    def test_an_event_at_the_limits_is_taken_and_nothing_is_said(self) -> None:
        empty = len(event(0, n=2).encode())
        for edge in (event(MAX_EVENT - empty, n=2), event(tags=MAX_TAGS, n=3)):
            with relays(Hostile([edge])) as urls:
                answer = query(urls)
            self.assertEqual(len(answer.events), 1)
            self.assertEqual(answer.reports[0].too_large, ())
            self.assertEqual(answer.missed, ())

    def read_one(self, raw: str, named: bool = True) -> RelayAnswer:
        kind = json.loads(raw)["kind"]
        asked = Filter(kinds=(kind,), authors=(AUTHOR,) if named else ())
        with relays(Hostile([raw])) as urls:
            return NostrRelays(loopback=True).query([asked], urls, outbox=(), timeout=20.0)

    def test_a_list_asked_of_its_author_is_taken_up_to_the_list_limits(self) -> None:
        for kind in (3, 10_000, 30_003):
            for raw in (listed(kind, size=MAX_LIST_EVENT), listed(kind, tags=MAX_LIST_TAGS - 1)):
                with self.subTest(kind=kind, bytes=len(raw)):
                    answer = self.read_one(raw)
                    self.assertEqual(len(answer.events), 1)
                    self.assertEqual(answer.reports[0].too_large, ())

    def test_past_the_list_limits_or_unasked_of_its_author_the_lower_hold(self) -> None:
        cases = {
            "a byte over": (listed(3, size=MAX_LIST_EVENT + 1), True),
            "a tag over": (listed(3, tags=MAX_LIST_TAGS + 1), True),
            "no author named": (listed(3, tags=MAX_TAGS + 1), False),
            "no author named, mutes": (listed(10_000, size=MAX_EVENT + 1), False),
            "kind 1": (listed(1, tags=MAX_TAGS + 1), True),
            "kind 9999": (listed(9_999, tags=MAX_TAGS + 1), True),
            "kind 30004": (listed(30_004, tags=MAX_TAGS + 1), True),
        }
        for name, (raw, named) in cases.items():
            with self.subTest(name):
                answer = self.read_one(raw, named)
                self.assertEqual(answer.events, ())
                self.assertEqual(len(answer.reports[0].too_large), 1)

    def test_the_kept_mode_keeps_a_long_follow_list_from_a_read_or_live(self) -> None:
        wanted = Filter(kinds=(3,), authors=(AUTHOR,))
        for quiet in (True, False):
            with self.subTest(quiet_live=quiet):
                store = MemoryStore()
                store.follow(Follows(extra=frozenset({wanted})))
                # The loop takes a kind Fuzz does not read when extra() matches it.
                loop = kept.Loop(
                    store, "regtest", loopback=True, extra=lambda raw: raw["kind"] == 3
                )
                raw = listed(3, tags=MAX_TAGS + 1)
                with relays(Hostile([raw], quiet_live=quiet)) as (url,):
                    loop.start()
                    try:
                        loop.follow(url, [wanted])
                        until = time.monotonic() + 20
                        while time.monotonic() < until and not store.events([wanted]):
                            time.sleep(0.05)
                        self.assertEqual(len(store.events([wanted])), 1)
                        self.assertEqual(store.too_large([wanted]), ())
                    finally:
                        loop.stop()

    def test_a_program_s_lower_byte_limits_hold(self) -> None:
        def sends(n: int) -> Hostile:
            return Hostile([event(100_000, n=10 * n + i) for i in range(4)])

        with relays(sends(1)) as urls:
            made = NostrRelays(loopback=True, relay_bytes=300_000)
            alone = made.query([WANTED], urls, outbox=(), timeout=20.0)
        self.assertIn("more than 300000 bytes", alone.reports[0].error or "")
        with relays(sends(1), sends(2), sends(3)) as urls:
            made = NostrRelays(loopback=True, query_bytes=500_000)
            together = made.query([WANTED], urls, outbox=(), timeout=20.0)
        errors = [r.error for r in together.reports if r.error]
        self.assertTrue(errors, "one relay is cut")
        self.assertIn("500000 bytes together", errors[0])
        self.assertEqual(set(together.missed), {r.relay for r in together.reports if r.error})

    def test_a_byte_limit_past_the_library_s_is_refused(self) -> None:
        for relay_bytes, query_bytes in (
            (RELAY_BYTES + 1, QUERY_BYTES),
            (RELAY_BYTES, QUERY_BYTES + 1),
            (0, QUERY_BYTES),
            (RELAY_BYTES, 0),
        ):
            with self.subTest(relay=relay_bytes, query=query_bytes):
                with self.assertRaises(RefusedError):
                    NostrRelays(relay_bytes=relay_bytes, query_bytes=query_bytes)
        NostrRelays(relay_bytes=RELAY_BYTES, query_bytes=QUERY_BYTES)

    def test_a_tag_of_many_strings_counts_against_the_tag_budget(self) -> None:
        def long(n: int) -> str:
            built = EventBuilder(Kind(1), f"{n}").tags([Tag.parse(["t"] + [""] * 30_000)])
            return built.finalize(KEYS).as_json()

        with relays(Hostile([long(1), long(2), event(n=3)])) as urls:
            answer = query(urls)
        self.assertEqual(len(answer.events), 2)
        self.assertTrue(answer.reports[0].capped)
        self.assertEqual(answer.missed, tuple(urls))

    def test_tags_past_the_relay_budget_are_left_out(self) -> None:
        heavy = [event(tags=1000, n=n) for n in range(30)]
        with relays(Hostile([*heavy, event(n=99)])) as urls:
            answer = query(urls)
        self.assertLessEqual(len(answer.events), len(heavy))
        self.assertEqual(len(answer.events), RELAY_TAGS // (1000 - LIGHT_TAGS) + 1)
        self.assertTrue(answer.reports[0].capped)
        self.assertEqual(answer.missed, tuple(urls))

    def test_large_events_past_the_relay_budget_are_refused(self) -> None:
        events = [event(60_000, n=n) for n in range(RELAY_BYTES // 60_000 + 5)]
        self.assert_dropped(Hostile(events), f"more than {RELAY_BYTES} bytes")

    def test_small_events_past_the_relay_budget_are_refused(self) -> None:
        small = [event(n=n) for n in range(10)]
        self.assert_dropped(Hostile(small, endless=True), f"more than {RELAY_BYTES} bytes")

    def test_a_relay_that_never_ends_is_dropped_before_the_timeout(self) -> None:
        with relays(Hostile([event()], endless=True)) as urls:
            started = time.monotonic()
            answer = query(urls, timeout=30.0)
        self.assertLess(time.monotonic() - started, 15.0)
        self.assertEqual(answer.missed, tuple(urls))

    def test_many_relays_share_the_query_budget(self) -> None:
        many = QUERY_BYTES // RELAY_BYTES + 3
        per_relay = RELAY_BYTES // 100_000 - 2
        large = [
            Hostile([event(100_000, n=1000 * i + n) for n in range(per_relay)]) for i in range(many)
        ]
        small = Hostile([event(n=1)])
        with relays(*large, small) as urls:
            answer = query(urls)
        self.assertLessEqual(held(answer), QUERY_BYTES)
        reports = {r.relay: r for r in answer.reports}
        self.assertTrue(reports[urls[-1]].eose, "a small relay counts beside the large")
        self.assertNotIn(urls[-1], answer.missed)
        self.assertGreaterEqual(len(answer.missed), 1)
        for url in answer.missed:
            self.assertIn(f"{QUERY_BYTES} bytes", reports[url].error or "")

    def test_no_compression_is_offered(self) -> None:
        relay = Hostile([event()])
        with relays(relay) as urls:
            query(urls)
        self.assertEqual(relay.offered, [None])

    def test_the_kept_mode_drops_such_a_relay(self) -> None:
        store = MemoryStore()
        loop = kept.Loop(store, "regtest", loopback=True)
        with relays(Hostile([event(n=1)], endless=True)) as (url,):
            loop.start()
            try:
                loop.follow(url, [WANTED])
                until = time.monotonic() + 20
                errors: list[str | None] = []
                while time.monotonic() < until and "bytes" not in str(errors):
                    errors = [s.error for s in loop.status()]
                    time.sleep(0.05)
                self.assertIn("bytes", str(errors))
                self.assertFalse(any(s.caught_up for s in loop.status()))
            finally:
                loop.stop()

    def test_the_kept_mode_keeps_what_sits_beside_an_event_past_a_limit(self) -> None:
        store = MemoryStore()
        loop = kept.Loop(store, "regtest", loopback=True)
        events = [publication(MAX_TAGS), publication(0)]
        wanted = Filter(kinds=(fuzz.PUBLICATION_KIND,), authors=WANTED.authors)
        with relays(Hostile(events)) as (url,):
            loop.start()
            try:
                loop.follow(url, [wanted])
                until = time.monotonic() + 20
                while time.monotonic() < until and not any(s.caught_up for s in loop.status()):
                    time.sleep(0.05)
                self.assertTrue(any(s.caught_up for s in loop.status()))
                self.assertEqual(len(store.events([wanted])), 1)
                # Refused, so negentropy does not ask for it again.
                known = [id for id, _ in store.items([wanted])]
                self.assertIn(json.loads(events[0])["id"], known)
            finally:
                loop.stop()

    def test_the_kept_mode_names_an_event_past_a_limit_from_a_read_or_live(self) -> None:
        wanted = Filter(kinds=(fuzz.PUBLICATION_KIND,), authors=WANTED.authors)
        # quiet_live: the live REQs send nothing, so only a catch-up read has it.
        for quiet in (True, False):
            with self.subTest(quiet_live=quiet):
                store = MemoryStore()
                loop = kept.Loop(store, "regtest", loopback=True)
                with relays(Hostile([publication(MAX_TAGS)], quiet_live=quiet)) as (url,):
                    loop.start()
                    try:
                        loop.follow(url, [wanted])
                        until = time.monotonic() + 20
                        while time.monotonic() < until and not store.too_large([wanted]):
                            time.sleep(0.05)
                        self.assertEqual(
                            store.too_large([wanted]), ((fuzz.PUBLICATION_KIND, AUTHOR),)
                        )
                    finally:
                        loop.stop()

    def test_the_kept_mode_keeps_what_a_cut_read_gave(self) -> None:
        store = MemoryStore()
        loop = kept.Loop(store, "regtest", loopback=True)
        wanted = Filter(kinds=(fuzz.PUBLICATION_KIND,), authors=WANTED.authors)
        large = [event(60_000, n=n) for n in range(kept.RELAY_PER_WINDOW // 60_000 + 5)]
        with relays(Hostile([publication(0), *large], quiet_live=True)) as (url,):
            loop.start()
            try:
                loop.follow(url, [wanted, WANTED])
                until = time.monotonic() + 45
                errors: list[str | None] = []
                while time.monotonic() < until and "bytes" not in str(errors):
                    errors = [s.error for s in loop.status()]
                    time.sleep(0.05)
                self.assertIn("bytes", str(errors))
                self.assertEqual(len(store.events([wanted])), 1)
            finally:
                loop.stop()


if __name__ == "__main__":
    unittest.main()
