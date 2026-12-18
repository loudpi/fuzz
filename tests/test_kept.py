"""The kept loop's steps against a fake nostr-sdk client: live REQs swapped
when the followed items change, the relay closes one or sends one again
with no EOSE; a relay's last error and when it came, logged once while it
stays, a NOTICE, escaped and cut; a store that fails, a read with an error
item after its EOSE, catch-up by REQ page by page, a relay not caught up
from each follow until the loop takes it, and a start that fails."""

import asyncio
import json
import sqlite3
import unittest
from collections.abc import Mapping, Sequence
from functools import partial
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
    RelayStatus,
    RelayUrl,
    ReqTarget,
    Tag,
    Timestamp,
)

from loudpi.fuzz import keep
from loudpi.fuzz.adapters import _reqs as reqs
from loudpi.fuzz.adapters import kept, outbound
from loudpi.fuzz.events.nip01 import JsonObject
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.values import Key
from loudpi.fuzz.ports import Added, Filter, Follows, Refused

URL = "ws://127.0.0.1:1"
P = Key("a" * 64)
PUB = 39741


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


class Item:
    """One item of a fake REQ stream: an event or an error."""

    def __init__(self, error: str) -> None:
        self.event: Event | None = None
        self.error: str | None = error


class Stream:
    """A fake REQ stream that gives its items, then ends."""

    def __init__(self, items: Sequence[Item]) -> None:
        self.items = list(items)

    async def next(self) -> Item | None:
        await asyncio.sleep(0.01)
        return self.items.pop(0) if self.items else None


class Relay:
    """A fake nostr-sdk relay: connected or not."""

    def __init__(self) -> None:
        self.up = True

    def status(self) -> RelayStatus:
        return RelayStatus.CONNECTED if self.up else RelayStatus.DISCONNECTED


class Fake:
    """A fake nostr-sdk client: it answers each REQ at once, with EOSE or
    with CLOSED and the reason in refuse, and holds the REQs open; a read
    ends with EOSE and the error items in errors. Its one relay connects at
    once."""

    def __init__(self, notes: Notes) -> None:
        self.notes = notes
        self.open: set[str] = set()
        self.refuse: str | None = None
        self.errors: list[str] = []
        self.peer = Relay()

    async def subscribe(self, target: ReqTarget, id: str) -> None:
        if self.refuse is None:
            self.open.add(id)
            self.notes.put(RelayMessage.eose(id))
        else:
            self.notes.put(RelayMessage.closed(id, self.refuse))

    async def unsubscribe(self, id: str) -> None:
        self.open.discard(id)

    async def relay(self, url: RelayUrl) -> Relay:
        return self.peer

    async def connect_relay(self, url: RelayUrl) -> None:
        self.peer.up = True

    async def stream_events(self, target: ReqTarget, id: str, *_: object) -> Stream:
        self.notes.put(RelayMessage.eose(id))
        return Stream([Item(error) for error in self.errors])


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
        """The items followed, the new ones pending, as Loop.followed does."""
        before = self.watch.followed()
        self.watch.items = tuple(items)
        self.loop.replan(self.watch)
        self.watch.pending |= self.watch.followed() - before

    def held(self) -> set[str]:
        """The names of the items an open REQ that had its EOSE holds."""
        live = [sub for sub in self.watch.live if sub.eose and sub.id in self.fake.open]
        return {reqs.name(item) for sub in live for item in reqs.items(sub.filters)}

    async def swaps(self) -> list[set[str]]:
        """Each swap until none differs: the followed items then held by no
        open REQ and not pending."""
        lost = []
        while await self.loop.swap(self.watch):
            lost.append(self.watch.followed() - self.held() - self.watch.pending)
        return lost

    async def settle(self) -> None:
        for _ in range(5):
            await asyncio.sleep(0)


class Swap(unittest.TestCase):
    def test_an_item_a_swap_moves_out_of_every_open_req_is_pending(self) -> None:
        async def main() -> list[set[str]]:
            rig = Rig()
            rig.plan(kinds(*range(1, 21)))
            await rig.swaps()
            rig.watch.pending.clear()
            rig.plan(kinds(100, *range(1, 21)))
            self.assertEqual(len(rig.watch.plan.reqs), 3)
            return await rig.swaps()

        self.assertEqual(asyncio.run(main()), [set(), set(), set()])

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

    def test_a_live_req_the_relay_closes_is_opened_again_and_its_items_caught_up(self) -> None:
        async def main() -> None:
            rig = Rig()
            rig.plan(kinds(1, 2))
            await rig.swaps()
            rig.watch.pending.clear()
            old = rig.watch.live[0]
            rig.fake.open.discard(old.id)
            rig.notes.put(RelayMessage.closed(old.id, "error: shutting down"))
            await rig.settle()
            self.assertIn("shutting down", rig.watch.error or "")
            self.assertEqual(rig.watch.pending, rig.watch.followed())
            self.assertTrue(await rig.loop.swap(rig.watch))
            self.assertEqual(rig.held(), rig.watch.followed())
            self.assertFalse(await rig.loop.swap(rig.watch))

        asyncio.run(main())


class Errors(unittest.TestCase):
    def test_the_same_error_is_logged_once_until_the_relay_is_caught_up_again(self) -> None:
        async def main() -> list[str]:
            rig = Rig()
            rig.plan(kinds(1))
            await rig.swaps()
            rig.watch.pending.clear()
            rig.loop.publish(rig.watch)
            with self.assertLogs(kept.logger, "WARNING") as logged:
                await rig.loop.fail(rig.watch, "a fault")
                await rig.loop.fail(rig.watch, "a fault")
                rig.watch.pending.add("item")
                rig.loop.publish(rig.watch)
                rig.watch.pending.clear()
                rig.loop.publish(rig.watch)
                await rig.loop.fail(rig.watch, "a fault")
            return [record.getMessage() for record in logged.records]

        self.assertEqual(asyncio.run(main()), [f"kept: {URL}: a fault"] * 2)

    def test_a_notice_is_the_error_logged_at_most_once_a_minute(self) -> None:
        async def main() -> list[str]:
            rig = Rig()
            with self.assertLogs(kept.logger, "WARNING") as logged:
                for text in ("slow down", "stop", "slow down"):
                    rig.notes.put(RelayMessage.notice(text))
                    await rig.settle()
                    self.assertEqual(rig.watch.error, f"NOTICE: {text}")
                    self.assertIsNotNone(rig.watch.error_at)
            return [record.getMessage() for record in logged.records]

        self.assertEqual(asyncio.run(main()), [f"kept: {URL}: NOTICE: slow down"])

    def test_a_notice_leaves_an_error_from_since_the_relay_was_last_caught_up(self) -> None:
        async def main() -> str | None:
            rig = Rig()
            rig.plan(kinds(1))
            await rig.swaps()
            rig.fake.refuse = "rate-limited: slow down"
            rig.plan(kinds(1, 2))
            await rig.loop.swap(rig.watch)
            rig.notes.put(RelayMessage.notice("hello"))
            await rig.settle()
            return rig.watch.error

        self.assertIn("rate-limited: slow down", asyncio.run(main()) or "")

    def test_a_relay_s_text_is_escaped_and_cut_in_the_error_and_the_log(self) -> None:
        async def main() -> tuple[str | None, list[str]]:
            rig = Rig()
            with self.assertLogs(kept.logger, "WARNING") as logged:
                rig.notes.put(RelayMessage.notice("a\nkept: forged\x1b[0m" + "x" * 1000))
                await rig.settle()
            return rig.watch.error, [record.getMessage() for record in logged.records]

        error, logged = asyncio.run(main())
        self.assertTrue((error or "").startswith("NOTICE: a\\nkept: forged\\x1b[0m"))
        self.assertLessEqual(len(error or ""), kept.SAID + len("NOTICE: ") + 3)
        self.assertEqual(logged, [f"kept: {URL}: {error}"])

    def test_once_the_listener_stopped_that_stays_the_error_logged_once(self) -> None:
        async def main() -> tuple[str | None, list[str]]:
            rig = Rig()
            rig.listener.cancel()
            await rig.settle()
            with self.assertLogs(kept.logger, "WARNING") as logged:
                for _ in range(2):
                    rig.loop.publish(rig.watch)
                    await rig.loop.fail(rig.watch, "a fault")
            return rig.watch.error, [record.getMessage() for record in logged.records]

        error, logged = asyncio.run(main())
        self.assertEqual(error, "the loop's listener stopped")
        self.assertEqual(logged, [f"kept: {URL}: the loop's listener stopped"])

    def test_a_live_req_sent_again_after_a_reconnect_with_no_eose_is_opened_again(self) -> None:
        async def main() -> None:
            rig = Rig()
            rig.plan(kinds(1, 2))
            await rig.swaps()
            rig.watch.pending.clear()
            rig.watch.read_nip11, rig.watch.delay = True, 0.0
            old = rig.watch.live[0]
            rig.fake.peer.up = False
            with (
                mock.patch.object(kept, "WAIT", 0.05),
                mock.patch.object(outbound, "guard"),
                self.assertLogs(kept.logger, "WARNING"),
            ):
                self.assertTrue(await rig.loop.connect(rig.watch))
                self.assertFalse(await rig.loop.swap(rig.watch))
                await asyncio.sleep(0.1)
                self.assertTrue(await rig.loop.swap(rig.watch))
            self.assertIn("no EOSE in 0.05 s", rig.watch.error or "")
            self.assertIsNot(rig.watch.live[0], old)
            self.assertEqual(rig.held(), rig.watch.followed())

        asyncio.run(main())

    def test_a_catch_up_read_that_had_its_eose_holds_despite_an_error_item(self) -> None:
        async def main() -> list[JsonObject] | None:
            rig = Rig()
            rig.fake.errors = ["timeout"]
            return await rig.loop.ask(rig.watch, Filter(kinds=(1,)))

        self.assertEqual(asyncio.run(main()), [])

    def test_an_error_stays_with_its_time_once_the_relay_is_caught_up(self) -> None:
        async def main() -> kept.Status:
            rig = Rig()
            rig.plan(kinds(1))
            await rig.swaps()
            rig.fake.refuse = "rate-limited: slow down"
            rig.plan(kinds(1, 2))
            await rig.loop.swap(rig.watch)
            rig.fake.refuse = None
            await rig.swaps()
            rig.watch.pending.clear()
            rig.loop.asks[URL] = rig.watch.asked
            with mock.patch.object(rig.loop, "connect", return_value=True):
                await rig.loop.step(rig.watch)
            return rig.loop.seen[URL]

        found = asyncio.run(main())
        self.assertTrue(found.caught_up)
        self.assertIn("rate-limited: slow down", found.error or "")
        self.assertIsNotNone(found.error_at)


def signed(kind: int, at: int, d: str = "x") -> Event:
    builder = EventBuilder(Kind(kind), "").tags([Tag.parse(["d", d])])
    return builder.custom_created_at(Timestamp.from_secs(at)).finalize(KEYS)


KEYS = Keys.generate()
K = Key(KEYS.public_key().to_hex())


class Failing(unittest.TestCase):
    def test_a_store_error_on_a_live_event_keeps_the_listener_and_catches_the_items_up(
        self,
    ) -> None:
        async def main() -> None:
            rig = Rig(Broken())
            rig.plan([Filter(kinds=(1,), authors=(K,))])
            await rig.swaps()
            rig.watch.pending.clear()
            sub = rig.watch.live[0]
            rig.notes.put(RelayMessage.event(sub.id, signed(1, 1000)))
            await rig.settle()
            self.assertFalse(rig.listener.done())
            self.assertIn("disk I/O error", rig.watch.error or "")
            self.assertEqual(rig.watch.pending, rig.watch.followed())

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


class Pages:
    """A fake relay for Loop.ask: at most limit events per REQ, newest
    first; None for each REQ after the first fail ones."""

    def __init__(self, events: list[JsonObject], limit: int, fail: int | None = None) -> None:
        self.events, self.limit, self.fail, self.asked = events, limit, fail, 0

    async def ask(self, watch: kept.Watch, filter: Filter) -> list[JsonObject] | None:
        self.asked += 1
        if self.fail is not None and self.asked > self.fail:
            return None
        found = keep.ranked([e for e in self.events if keep.matches(filter, e)])
        return found[: min(self.limit, filter.limit or self.limit)]


def publication(d: str, at: int) -> JsonObject:
    found: JsonObject = json.loads(signed(PUB, at, d).as_json())
    return found


class ByReq(unittest.TestCase):
    def test_each_page_is_stored_as_it_comes(self) -> None:
        events = [publication(f"{n:064x}", 1000 + n) for n in range(5)]
        store = MemoryStore()
        item = Filter(kinds=(PUB,), authors=(K,))

        async def main() -> bool:
            rig = Rig(store)
            pages = Pages(events, limit=3, fail=1)
            with mock.patch.object(rig.loop, "ask", pages.ask):
                return await rig.loop.by_req(rig.watch, [item])

        self.assertFalse(asyncio.run(main()))
        self.assertEqual(len(store.events([item])), 3)

    def test_unsure_seconds_stay_until_negentropy_reads_them(self) -> None:
        item = Filter(kinds=(PUB,), authors=(K,))
        name = reqs.name(item)
        store = MemoryStore()
        store.mark(URL, [name], 5000)

        async def main() -> tuple[int, ...]:
            rig = Rig(store)
            rig.watch.unsure[name] = (900,)
            pages = Pages([publication("0" * 64, 4800)], limit=500)
            with mock.patch.object(rig.loop, "ask", pages.ask):
                self.assertTrue(await rig.loop.by_req(rig.watch, [item]))
            return rig.watch.unsure[name]

        self.assertEqual(asyncio.run(main()), (900,))


class Seen(unittest.TestCase):
    def test_a_follow_marks_the_relay_not_caught_up_at_once_and_stop_forgets_it(self) -> None:
        loop = kept.Loop(MemoryStore(), "regtest")
        loop.loop, loop.thread, loop.done = mock.Mock(), mock.Mock(), mock.Mock()
        loop.seen[URL] = kept.Status(URL, True, True)
        loop.follow(URL, kinds(1))
        self.assertEqual([found.caught_up for found in loop.status()], [False])
        loop.stop()
        self.assertEqual(loop.status(), ())


class Take(unittest.TestCase):
    def test_an_event_fuzz_does_not_read_is_kept_when_an_extra_filter_matches_it(self) -> None:
        keys = Keys.generate()
        found = [EventBuilder(Kind(n), "{}").finalize(keys) for n in (0, 1)]
        profile, note = (cast(JsonObject, json.loads(e.as_json())) for e in found)
        named = Filter(kinds=(0,), authors=(Key(keys.public_key().to_hex()),))
        store = MemoryStore()
        store.follow(Follows(extra=frozenset({named})))
        loop = kept.Loop(store, "regtest", extra=partial(keep.matches, named))
        loop.take([profile, note], [Filter(kinds=(0, 1))])
        self.assertEqual([e["id"] for e in store.events([Filter(kinds=())])], [profile["id"]])
        self.assertEqual(store.items([Filter(kinds=(1,))]), ((note["id"], note["created_at"]),))


class Start(unittest.TestCase):
    def test_a_loop_that_fails_to_start_says_so(self) -> None:
        loop = kept.Loop(MemoryStore(), "regtest")
        with mock.patch.object(kept, "ClientBuilder", side_effect=RuntimeError("no client")):
            with self.assertRaisesRegex(RuntimeError, "no client"):
                loop.start()


if __name__ == "__main__":
    unittest.main()
