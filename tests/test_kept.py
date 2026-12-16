"""The kept loop's steps against a fake nostr-sdk client: live REQs swapped
when the relay closes one, a store that fails, and a start that fails."""

import asyncio
import sqlite3
import unittest
from collections.abc import Mapping, Sequence
from typing import cast
from unittest import mock

from nostr_sdk import (
    ClientNotification,
    ClientNotificationStream,
    Event,
    EventBuilder,
    Keys,
    Kind,
    RelayMessage,
    RelayUrl,
    ReqTarget,
    Tag,
    Timestamp,
)

from loudpi.fuzz.adapters import _reqs as reqs
from loudpi.fuzz.adapters import kept
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.values import Key
from loudpi.fuzz.ports import Added, Filter, Refused

URL = "ws://127.0.0.1:1"
P = Key("a" * 64)


def kinds(*numbers: int) -> list[Filter]:
    """One item per kind, none of them merged with another."""
    return [Filter(kinds=(n,), authors=(P,)) for n in numbers]


class Notes:
    """A fake notification stream."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[ClientNotification.MESSAGE | None] = asyncio.Queue()

    async def next(self) -> ClientNotification.MESSAGE | None:
        return await self.queue.get()

    def put(self, message: RelayMessage) -> None:
        url = RelayUrl.parse(URL)
        self.queue.put_nowait(ClientNotification.MESSAGE(relay_url=url, message=message))


class Fake:
    """A fake nostr-sdk client: it answers each REQ at once, with EOSE or
    with CLOSED and the reason in refuse, and holds the REQs open."""

    def __init__(self, notes: Notes) -> None:
        self.notes = notes
        self.open: set[str] = set()
        self.refuse: str | None = None

    async def subscribe(self, target: ReqTarget, id: str) -> None:
        if self.refuse is None:
            self.open.add(id)
            self.notes.put(RelayMessage.eose(id))
        else:
            self.notes.put(RelayMessage.closed(id, self.refuse))

    async def unsubscribe(self, id: str) -> None:
        self.open.discard(id)


class Broken(MemoryStore):
    """A store whose writes fail."""

    def add(self, events: Sequence[Mapping[str, object]]) -> Added:
        raise sqlite3.OperationalError("disk I/O error")

    def refuse(self, refused: Sequence[Refused]) -> None:
        raise sqlite3.OperationalError("disk I/O error")


class Rig:
    """A Loop on the fake client, with its listener, and one relay's Watch."""

    def __init__(self, store: MemoryStore | None = None) -> None:
        self.notes = Notes()
        self.fake = Fake(self.notes)
        self.store = MemoryStore() if store is None else store
        self.loop = kept.Loop(self.store, "regtest")
        self.loop.client = self.fake  # type: ignore[assignment]
        stream = cast(ClientNotificationStream, self.notes)
        self.listener = self.loop.listener = asyncio.create_task(self.loop.listen(stream))
        self.watch = kept.Watch(URL)
        self.watch.up = True
        self.watch.pause = 0.01
        self.loop.watches[URL] = self.watch

    def plan(self, items: Sequence[Filter]) -> None:
        """The items followed, as Loop.followed does."""
        self.watch.items = tuple(items)
        self.loop.replan(self.watch)

    def followed(self) -> set[str]:
        return {reqs.name(item) for item in self.watch.plan.followed}

    def held(self) -> set[str]:
        """The names of the items an open REQ that had its EOSE holds."""
        live = [sub for sub in self.watch.live if sub.eose and sub.id in self.fake.open]
        return {reqs.name(item) for sub in live for item in reqs.items(sub.filters)}

    async def swaps(self) -> None:
        """Each swap until none differs."""
        while await self.loop.swap(self.watch):
            pass

    async def settle(self) -> None:
        for _ in range(5):
            await asyncio.sleep(0)


class Swap(unittest.TestCase):
    def test_a_new_req_the_relay_closes_leaves_the_old_one_open(self) -> None:
        async def main() -> None:
            rig = Rig()
            rig.plan(kinds(1, 2))
            await rig.swaps()
            before = [sub.id for sub in rig.watch.live]
            rig.fake.refuse = "rate-limited: slow down"
            rig.plan(kinds(1, 2, 3))
            self.assertTrue(await rig.loop.swap(rig.watch))
            self.assertEqual([sub.id for sub in rig.watch.live], before)
            self.assertEqual(rig.fake.open, set(before))
            self.assertIn("rate-limited", rig.watch.error or "")

        asyncio.run(main())

    def test_a_live_req_the_relay_closes_is_opened_again(self) -> None:
        async def main() -> None:
            rig = Rig()
            rig.plan(kinds(1, 2))
            await rig.swaps()
            old = rig.watch.live[0]
            rig.fake.open.discard(old.id)
            rig.notes.put(RelayMessage.closed(old.id, "error: shutting down"))
            await rig.settle()
            self.assertIn("shutting down", rig.watch.error or "")
            self.assertTrue(await rig.loop.swap(rig.watch))
            self.assertEqual(rig.held(), rig.followed())
            self.assertFalse(await rig.loop.swap(rig.watch))

        asyncio.run(main())


def signed(kind: int, at: int, d: str = "x") -> Event:
    builder = EventBuilder(Kind(kind), "").tags([Tag.parse(["d", d])])
    return builder.custom_created_at(Timestamp.from_secs(at)).finalize(KEYS)


KEYS = Keys.generate()
K = Key(KEYS.public_key().to_hex())


class Failing(unittest.TestCase):
    def test_a_store_error_on_a_live_event_keeps_the_listener(self) -> None:
        async def main() -> None:
            rig = Rig(Broken())
            rig.plan([Filter(kinds=(1,), authors=(K,))])
            await rig.swaps()
            sub = rig.watch.live[0]
            rig.notes.put(RelayMessage.event(sub.id, signed(1, 1000)))
            await rig.settle()
            self.assertFalse(rig.listener.done())
            self.assertIn("disk I/O error", rig.watch.error or "")

        asyncio.run(main())

    def test_any_error_in_a_step_is_reported_and_the_relay_tried_again(self) -> None:
        async def main() -> None:
            rig = Rig()
            calls = []

            async def step(watch: kept.Watch) -> None:
                calls.append(watch)
                if len(calls) == 1:
                    raise sqlite3.OperationalError("database is locked")
                await asyncio.sleep(10)

            with mock.patch.object(rig.loop, "step", step):
                task = asyncio.create_task(rig.loop.work(rig.watch))
                await asyncio.sleep(0.2)
                self.assertFalse(task.done())
                self.assertEqual(len(calls), 2)
                self.assertIn("database is locked", rig.watch.error or "")
                task.cancel()

        asyncio.run(main())


class Start(unittest.TestCase):
    def test_a_loop_that_fails_to_start_says_so(self) -> None:
        loop = kept.Loop(MemoryStore(), "regtest")
        with mock.patch.object(kept, "ClientBuilder", side_effect=RuntimeError("no client")):
            with self.assertRaisesRegex(RuntimeError, "no client"):
                loop.start()


if __name__ == "__main__":
    unittest.main()
