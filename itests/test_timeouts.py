"""A call that runs out of time stays inside the library's errors: a relay
read or send answers, and a bunker raises an OutOfTimeError."""

import json
import socket
import unittest

from nostr_sdk import EventBuilder, Keys, Kind

from loudpi import fuzz
from loudpi.fuzz.adapters.relays import NostrRelays


class SilentRelay(unittest.TestCase):
    """A server that takes the connection and never says a word."""

    def setUp(self) -> None:
        quiet = socket.socket()
        quiet.bind(("127.0.0.1", 0))
        quiet.listen(50)
        self.addCleanup(quiet.close)
        self.url = f"ws://127.0.0.1:{quiet.getsockname()[1]}"

    def test_a_read_with_no_time_left_misses_the_relay(self) -> None:
        answer = NostrRelays(loopback=True).query(
            [fuzz.Filter(kinds=(1,))], [self.url], outbox=[], timeout=0.0
        )
        self.assertEqual(answer.missed, (self.url,))

    def test_a_send_with_no_time_left_times_out_at_the_relay(self) -> None:
        event = EventBuilder(Kind(1), "").finalize(Keys.generate())
        found = NostrRelays(loopback=True).send(
            json.loads(event.as_json()),
            [self.url],
            timeout=0.0,
        )
        self.assertEqual([(o.server, o.status) for o in found], [(self.url, "timeout")])

    def test_a_silent_bunker_is_an_out_of_time_error(self) -> None:
        uri = f"bunker://{Keys.generate().public_key().to_hex()}?relay={self.url}"
        with self.assertRaises(fuzz.FuzzError) as raised:
            fuzz.BunkerSigner(uri, timeout=0.5, loopback=True)
        self.assertIsInstance(raised.exception, TimeoutError)
        self.assertIn("0.5 s", str(raised.exception))
