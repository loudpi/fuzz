"""What a relay may send: a byte budget per relay and per query, a largest
event and a largest number of tags. A relay past one is dropped and named; the
other relays still count. Each relay here is a WebSocket server on 127.0.0.1
that sends the events it is given."""

import asyncio
import json
import subprocess
import sys
import threading
import time
import unittest
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from itertools import count
from pathlib import Path

from nostr_sdk import EventBuilder, Keys, Kind, Tag
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz.adapters import kept
from loudpi.fuzz.adapters._pinned import LIGHT_TAGS, QUERY_BYTES, RELAY_BYTES, RELAY_TAGS
from loudpi.fuzz.adapters.relays import MAX_EVENT, MAX_TAGS, NostrRelays
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.values import Key as PublicKey
from loudpi.fuzz.ports import Filter, RelayAnswer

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


class Memory(unittest.TestCase):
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

    def test_one_event_past_a_limit_costs_only_itself(self) -> None:
        for large in (event(MAX_EVENT, n=2), event(tags=MAX_TAGS + 1, n=3)):
            with relays(Hostile([large, event(n=1)])) as urls:
                answer = query(urls)
            self.assertEqual(len(answer.events), 1)
            self.assertEqual(answer.missed, ())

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
