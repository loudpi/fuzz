"""The relay adapter against real nak relays on 127.0.0.1."""

import asyncio
import selectors
import socket
import threading
import time
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from unittest import mock

from nostr_sdk import Proxy

from loudpi.fuzz.adapters._pinned import Pins
from loudpi.fuzz.adapters.relays import NostrRelays
from loudpi.fuzz.model.values import Key as PublicKey
from loudpi.fuzz.model.values import RefusedError
from loudpi.fuzz.ports import Filter, RelayReport, Relays

from .processes import Key, free_port, raw, relay, silent


class Sends(unittest.TestCase):
    def test_an_event_reaches_the_relays_named_and_reads_back(self) -> None:
        key = Key()
        event = key.sign(1, content="hello")
        relays: Relays = NostrRelays(loopback=True)
        with relay() as one, relay() as two:
            outcomes = relays.send(event, [one], timeout=10.0)
            self.assertEqual([(o.server, o.status) for o in outcomes], [(one, "accepted")])
            wanted = Filter(kinds=(1,), authors=(PublicKey(str(event["pubkey"])),))
            found = relays.query([wanted], [one, two], outbox=(), timeout=10.0)
            self.assertEqual([e["id"] for e in found.events], [event["id"]])
            self.assertEqual(found.missed, ())
            # The other relay was never sent to.
            alone = relays.query([wanted], [two], outbox=(), timeout=10.0)
            self.assertEqual(alone.events, ())

    def test_a_relay_not_reached_is_missed_and_failed(self) -> None:
        dead = f"ws://127.0.0.1:{free_port()}"
        relays = NostrRelays(loopback=True)
        key = Key()
        outcomes = relays.send(key.sign(1), [dead], timeout=5.0)
        self.assertEqual([(o.server, o.status) for o in outcomes], [(dead, "failed")])
        found = relays.query([Filter(kinds=(1,))], [dead], outbox=(), timeout=5.0)
        self.assertEqual(found.missed, (dead,))


class TheGuard(unittest.TestCase):
    def test_a_loopback_relay_is_refused_unless_admitted(self) -> None:
        with relay() as one:
            outcomes = NostrRelays().send(Key().sign(1), [one], timeout=5.0)
            self.assertEqual([(o.server, o.status) for o in outcomes], [(one, "failed")])
            self.assertIn("host guard", outcomes[0].message)
            found = NostrRelays().query([Filter(kinds=(1,))], [one], outbox=(), timeout=5.0)
            self.assertEqual(found.missed, (one,))


class Reports(unittest.TestCase):
    """One report per relay tried: its EOSE, its cap, its error and the ids
    it sent, against a relay that answers, one that refuses, one that is
    late and one that hits the cap."""

    def test_a_relay_that_answers_sends_eose_and_its_ids(self) -> None:
        key = Key()
        note = key.sign(1, content="answered")
        relays = NostrRelays(loopback=True)
        with relay() as one, relay() as two:
            for url in (one, two):
                self.assertEqual(relays.send(note, [url], timeout=10.0)[0].status, "accepted")
            asked = Filter(kinds=(1,), authors=(PublicKey(str(note["pubkey"])),))
            found = relays.query([asked], [one, two], outbox=(), timeout=10.0)
            ids = (str(note["id"]),)
            self.assertEqual(
                found.reports,
                (RelayReport(one, eose=True, ids=ids), RelayReport(two, eose=True, ids=ids)),
            )
            self.assertEqual(found.missed, ())

    def test_a_relay_that_refuses_has_no_eose_and_its_reason(self) -> None:
        with relay(auth=True) as shut:
            found = NostrRelays(loopback=True).query(
                [Filter(kinds=(1,))], [shut], outbox=(), timeout=10.0
            )
        (report,) = found.reports
        self.assertEqual((report.relay, report.eose, report.ids), (shut, False, ()))
        self.assertTrue(str(report.error).startswith("auth-required:"), report.error)
        self.assertEqual(found.missed, (shut,))

    def test_a_late_relay_has_no_eose_and_no_error(self) -> None:
        with silent() as late, relay() as one:
            found = NostrRelays(loopback=True).query(
                [Filter(kinds=(1,))], [late, one], outbox=(), timeout=4.0
            )
        self.assertEqual(
            found.reports, (RelayReport(late, eose=False), RelayReport(one, eose=True))
        )
        self.assertEqual(found.missed, (late,))

    def test_a_relay_that_hits_the_cap_says_so(self) -> None:
        key = Key()
        notes = [key.sign(1, content=str(n)) for n in range(3)]
        relays = NostrRelays(loopback=True)
        author = PublicKey(str(notes[0]["pubkey"]))
        with relay() as one:
            for note in notes:
                self.assertEqual(relays.send(note, [one], timeout=10.0)[0].status, "accepted")
            for cap, limit, capped in ((2, None, True), (5, 1, True), (5, None, False)):
                with self.subTest(cap=cap, limit=limit):
                    asked = Filter(kinds=(1,), authors=(author,), limit=limit)
                    found = relays.query([asked], [one], outbox=(), timeout=10.0, cap=cap)
                    (report,) = found.reports
                    self.assertEqual((report.eose, report.capped), (True, capped))
                    self.assertEqual(len(report.ids), min(3, cap, limit or cap))
                    self.assertEqual([e["id"] for e in found.events], list(report.ids))
                    self.assertEqual(found.missed, (one,) if capped else ())

    def test_a_relay_that_closes_with_any_reason_has_no_eose_and_is_missed(self) -> None:
        for reason, error in (("", "closed with no reason"), ("no prefix here", None)):
            with self.subTest(reason=reason):

                def closes(asked: list[object], reason: str = reason) -> list[list[object]]:
                    return [["CLOSED", asked[1], reason]] if asked[0] == "REQ" else []

                with raw(closes) as shut:
                    found = NostrRelays(loopback=True).query(
                        [Filter(kinds=(1,))], [shut], outbox=(), timeout=4.0
                    )
                self.assertEqual(
                    found.reports, (RelayReport(shut, eose=False, error=error or reason),)
                )
                self.assertEqual(found.missed, (shut,))

    def test_a_relay_that_ignores_the_limit_is_capped_and_keeps_the_first(self) -> None:
        key = Key()
        notes = [key.sign(1, content=str(n)) for n in range(8)]

        def floods(asked: list[object]) -> list[list[object]]:
            if asked[0] != "REQ":
                return []
            return [["EVENT", asked[1], note] for note in notes] + [["EOSE", asked[1]]]

        with raw(floods) as loud:
            found = NostrRelays(loopback=True).query(
                [Filter(kinds=(1,))], [loud], outbox=(), timeout=4.0, cap=3
            )
        ids = tuple(str(note["id"]) for note in notes[:3])
        self.assertEqual(found.reports, (RelayReport(loud, eose=False, capped=True, ids=ids),))
        self.assertEqual(found.missed, (loud,))

    def test_ids_since_and_until_reach_the_relay(self) -> None:
        key = Key()
        note = key.sign(1, content="one of two")
        other = key.sign(1, content="two of two")
        relays = NostrRelays(loopback=True)
        with relay() as one:
            for sent in (note, other):
                self.assertEqual(relays.send(sent, [one], timeout=10.0)[0].status, "accepted")
            at = int(str(note["created_at"]))
            by_id = Filter(kinds=(1,), ids=(str(note["id"]),), since=at - 60, until=at + 60)
            found = relays.query([by_id], [one], outbox=(), timeout=10.0)
            self.assertEqual([e["id"] for e in found.events], [note["id"]])
            later = Filter(kinds=(1,), ids=(str(note["id"]),), since=at + 60)
            self.assertEqual(relays.query([later], [one], outbox=(), timeout=10.0).events, ())

    def test_a_relay_not_reached_or_refused_by_the_guard_says_why(self) -> None:
        dead = f"ws://127.0.0.1:{free_port()}"
        found = NostrRelays(loopback=True).query(
            [Filter(kinds=(1,))], [dead], outbox=(), timeout=4.0
        )
        self.assertEqual(found.reports, (RelayReport(dead, eose=False, error="not reached"),))
        with relay() as one:
            guarded = NostrRelays().query([Filter(kinds=(1,))], [one], outbox=(), timeout=4.0)
        self.assertEqual(
            guarded.reports, (RelayReport(one, eose=False, error="refused by the host guard"),)
        )

    def test_relays_named_for_the_call_are_read_and_reported(self) -> None:
        key = Key()
        note = key.sign(1, content="on the named relay")
        relays = NostrRelays(loopback=True)
        with relay() as given, relay() as named:
            self.assertEqual(relays.send(note, [named], timeout=10.0)[0].status, "accepted")
            asked = Filter(kinds=(1,), authors=(PublicKey(str(note["pubkey"])),))
            found = relays.query([asked], [given], outbox=(), timeout=10.0, named=[named])
            self.assertEqual([e["id"] for e in found.events], [note["id"]])
            self.assertEqual([r.relay for r in found.reports], [given, named])
            self.assertEqual(found.reports[1].ids, (str(note["id"]),))


class Outbox(unittest.TestCase):
    def test_the_write_relays_of_an_outbox_key_are_read(self) -> None:
        key = Key()
        relays = NostrRelays(loopback=True)
        with relay() as read, relay() as write:
            listed = key.sign(10002, [["r", write, "write"]])
            note = key.sign(1, content="only on the write relay")
            self.assertEqual(relays.send(listed, [read], timeout=10.0)[0].status, "accepted")
            self.assertEqual(relays.send(note, [write], timeout=10.0)[0].status, "accepted")
            author = PublicKey(str(note["pubkey"]))
            asked = Filter(kinds=(1,), authors=(author,))
            plain = relays.query([asked], [read], outbox=(), timeout=10.0)
            self.assertEqual(plain.events, ())
            found = relays.query([asked], [read], outbox=(author,), timeout=10.0)
            self.assertEqual([e["id"] for e in found.events], [note["id"]])
            self.assertEqual(found.outboxes, ((author, (write,)),))
            self.assertEqual([r.relay for r in found.reports], [read, write])
            self.assertTrue(all(r.eose for r in found.reports))


@contextmanager
def proxy_ports() -> Iterator[set[int]]:
    """The port of each proxy a nostr-sdk client is given, while entered."""
    ports: set[int] = set()
    proxy = Pins.proxy

    def recorded(pins: Pins) -> Proxy:
        assert pins.server is not None
        ports.add(pins.server.sockets[0].getsockname()[1])
        return proxy(pins)

    with mock.patch.object(Pins, "proxy", recorded):
        yield ports


def knocks(ports: set[int], seconds: float) -> int:
    """The connections made to the ports within seconds, each listened on."""
    listeners: list[socket.socket] = []
    with selectors.DefaultSelector() as waiting:
        for port in ports:
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
            listener.listen()
            waiting.register(listener, selectors.EVENT_READ)
            listeners.append(listener)
        count = 0
        until = time.monotonic() + seconds
        while (left := until - time.monotonic()) > 0:
            for found, _ in waiting.select(left):
                assert isinstance(found.fileobj, socket.socket)
                found.fileobj.accept()[0].close()
                count += 1
    for listener in listeners:
        listener.close()
    return count


class NoRetryAfterACall(unittest.TestCase):
    """A call's relay connections end with the call. nostr-sdk tries a
    connection it keeps again after 10 seconds, at the proxy of its call."""

    def test_no_relay_connection_is_tried_again_after_many_calls(self) -> None:
        key = Key()
        note = key.sign(1)
        asked = [Filter(kinds=(1,)), Filter(kinds=(0,))]
        with relay() as a, relay() as b, relay() as c, relay() as d:
            with proxy_ports() as ports:
                relays = NostrRelays(loopback=True)
                for _ in range(300):
                    relays.query(asked, [a, b, c, d], outbox=(), timeout=10.0)
                for _ in range(100):
                    relays.send(note, [a, b, c, d], timeout=10.0)
            self.assertEqual(knocks(ports, 30.0), 0)


class OneLoopPerCall(unittest.TestCase):
    """One event loop per call: nothing outlives a call, and a call inside a
    running loop is refused."""

    def test_no_thread_is_left_after_a_call(self) -> None:
        before = {thread.ident for thread in threading.enumerate()}
        with relay() as one:
            NostrRelays(loopback=True).send(Key().sign(1), [one], timeout=5.0)
            NostrRelays(loopback=True).query([Filter(kinds=(1,))], [one], outbox=(), timeout=5.0)
        after = {thread.ident for thread in threading.enumerate()}
        self.assertEqual(after - before, set())

    def test_a_call_inside_a_running_loop_is_refused(self) -> None:
        async def inside() -> None:
            NostrRelays(loopback=True).query([Filter(kinds=(1,))], [], outbox=(), timeout=1.0)

        with self.assertRaisesRegex(RefusedError, "asyncio.to_thread"):
            asyncio.run(inside())


if __name__ == "__main__":
    unittest.main()
