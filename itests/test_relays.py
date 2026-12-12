"""The relay adapter against real nak relays on 127.0.0.1."""

import asyncio
import threading
import unittest

from loudpi.fuzz.adapters.relays import NostrRelays
from loudpi.fuzz.model.values import Key as PublicKey
from loudpi.fuzz.model.values import RefusedError
from loudpi.fuzz.ports import Filter, Relays

from .processes import Key, free_port, relay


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
