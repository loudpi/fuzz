"""What Blossom itself defines: a blob's URL on a server, its extension and
a key's server list (BUD-01, BUD-03), with no rule of which URLs to fetch."""

import json
import unittest
from pathlib import Path

from loudpi.fuzz import blossom

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "nostr"
EVENTS = json.loads((FIXTURES / "events.json").read_text(encoding="utf-8"))

X = "251ab3c6475af5e39a44330b842740f9a139e56544e9fc0d81278622f10f9722"
HINT = f"https://blossom.example.com/{X}.mp3"
PUBLISHER = "9a8f3fecf0a3221b02a0da8a37d947d6c23599b6377f2c4ac3f8b594dfd62d4c"


class Extension(unittest.TestCase):
    def test_from_the_url_path(self) -> None:
        self.assertEqual(blossom.extension(HINT), ".mp3")
        self.assertEqual(blossom.extension("https://h/x.WAV?download=1#t=3"), ".WAV")
        self.assertEqual(blossom.extension("https://h/x.tar.gz"), ".gz")

    def test_none_without_a_url_or_a_dot(self) -> None:
        self.assertEqual(blossom.extension(None), "")
        self.assertEqual(blossom.extension(f"https://h/{X}"), "")
        self.assertEqual(blossom.extension("https://h.example.com/"), "")
        self.assertEqual(blossom.extension("https://h/dir.d/file"), "")

    def test_none_for_an_odd_suffix(self) -> None:
        self.assertEqual(blossom.extension("https://h/x.mp3%22"), "")
        self.assertEqual(blossom.extension("https://h/x.abcdefghijk"), "")
        self.assertEqual(blossom.extension("https://h/x."), "")


class Candidate(unittest.TestCase):
    def test_the_blob_url_on_a_server(self) -> None:
        self.assertEqual(
            blossom.candidate("https://h.example.com/", X, ".mp3"), HINT.replace("blossom", "h")
        )
        self.assertEqual(
            blossom.candidate("http://cdn.example.com", X, ""), f"http://cdn.example.com/{X}"
        )

    def test_a_server_with_a_query_or_fragment_is_no_base(self) -> None:
        self.assertIsNone(blossom.candidate("https://h.example.com/?a=1", X, ""))
        self.assertIsNone(blossom.candidate("https://h.example.com#f", X, ""))


class ServerLists(unittest.TestCase):
    def test_the_latest_list_of_each_key_every_server_once_whatever_its_scheme(self) -> None:
        found = blossom.server_lists(
            [EVENTS[name] for name in ("servers_older", "servers", "publication")]
        )
        self.assertEqual(
            found,
            {
                PUBLISHER: (
                    "https://blossom.example.com",
                    "http://cdn.example.com",
                    "http://localhost:3000/",
                    "https://media.example.org/",
                )
            },
        )


if __name__ == "__main__":
    unittest.main()
