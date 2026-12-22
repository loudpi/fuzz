"""What a relay may send: a byte budget per relay and per query, a largest
event and a largest number of tags. A relay past one is dropped and named; the
other relays still count. Each relay here is a WebSocket server on 127.0.0.1
that sends the events it is given."""

import asyncio
import json
import threading
import time
import unittest
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from itertools import count

from nostr_sdk import EventBuilder, Keys, Kind, Tag
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from loudpi.fuzz.adapters import kept
from loudpi.fuzz.adapters._pinned import QUERY_BYTES, RELAY_BYTES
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


class Hostile:
    """One relay: the events it answers a REQ with, again and again when
    endless, and the extensions each client offered it."""

    def __init__(self, events: Sequence[str], endless: bool = False) -> None:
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

    def test_an_event_over_the_largest_is_refused(self) -> None:
        self.assert_dropped(Hostile([event(MAX_EVENT)]), f"more than {MAX_EVENT} bytes")

    def test_an_event_with_too_many_tags_is_refused(self) -> None:
        self.assert_dropped(Hostile([event(tags=MAX_TAGS + 1)]), f"{MAX_TAGS} tags")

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
        for bad, why in (
            (Hostile([event(MAX_EVENT)]), f"more than {MAX_EVENT} bytes"),
            (Hostile([event(n=1)], endless=True), "bytes"),
        ):
            store = MemoryStore()
            loop = kept.Loop(store, "regtest", loopback=True)
            with self.subTest(why=why), relays(bad) as (url,):
                loop.start()
                try:
                    loop.follow(url, [WANTED])
                    until = time.monotonic() + 20
                    while time.monotonic() < until:
                        errors = [s.error for s in loop.status()]
                        if errors and why in (errors[0] or ""):
                            break
                        time.sleep(0.05)
                    self.assertIn(why, errors[0] or "")
                    self.assertFalse(any(s.caught_up for s in loop.status()))
                finally:
                    loop.stop()


if __name__ == "__main__":
    unittest.main()
