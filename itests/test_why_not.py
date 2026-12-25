"""The words for a relay not reached, from nostr-sdk's text of a connect."""

import unittest

from loudpi.fuzz.adapters.relays import met


class Met(unittest.TestCase):
    def test_no_text_of_the_relay_is_passed_on(self) -> None:
        certificate = 'IO error: invalid peer certificate: NotValidForName { presented: ["evil"] }'
        for said, words in (
            ("timeout", "timed out after 2.5 s"),
            ("HTTP error: 503 evil words", "HTTP 503 Service Unavailable"),
            ("HTTP error: 599 evil", "HTTP 599"),
            (certificate, "TLS: certificate NotValidForName"),
            ("IO error: evil", "TLS failed"),
            ("WebSocket protocol error: evil", ""),
            ("", ""),
        ):
            with self.subTest(said):
                self.assertEqual(met(said, "wss://relay.example", 2.5), words)
