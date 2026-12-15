"""NIP-19: the npub, note, nprofile, nevent and naddr a Fuzz client shows
keys and events as, each written and read back, NIP-19's own examples, and
every text that is not the form asked refused, a secret key's form among
them, with a message that never holds the text."""

import json
import unittest
from collections.abc import Callable
from pathlib import Path

from loudpi import fuzz
from loudpi.fuzz import nip19
from loudpi.fuzz.model.values import Coordinate, EventId, Key, RefusedError

from .test_keys import FORMS, bech32

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = json.loads((ROOT / "fixtures" / "nip19" / "examples.json").read_text(encoding="utf-8"))

KEY = Key("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d")
OTHER = Key("7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e")
ID = EventId("251ab3c6" * 8)
RELAYS = ("wss://relay.example", "ws://127.0.0.1:7777/nostr")

NPROFILES = (nip19.Nprofile(KEY), nip19.Nprofile(OTHER, RELAYS))
NEVENTS = (
    nip19.Nevent(ID),
    nip19.Nevent(ID, RELAYS[:1]),
    nip19.Nevent(ID, (), KEY),
    nip19.Nevent(ID, (), None, 1),
    nip19.Nevent(ID, RELAYS, OTHER, 39741),
)
NADDRS = (
    nip19.Naddr(Coordinate(f"39741:{KEY}:{ID}")),
    nip19.Naddr(Coordinate(f"0:{OTHER}:"), RELAYS),
    nip19.Naddr(Coordinate(f"30023:{KEY}:a:d with colons, and é")),
)


def tlv(type_: int, value: bytes) -> bytes:
    return bytes([type_, len(value)]) + value


# The TLVs of NADDRS[0], with no relay.
NADDR = tlv(0, ID.encode()) + tlv(2, bytes.fromhex(KEY)) + tlv(3, (39741).to_bytes(4))


def padded(prefix: str, data: bytes, length: int) -> str:
    """The text of prefix with data and then unknown TLVs, near length
    characters long."""
    left = (length - len(prefix) - 7) * 5 // 8 - len(data)
    while left > 257:
        data += tlv(9, bytes(200))
        left -= 202
    return bech32(prefix, data + tlv(9, bytes(left - 2)))


# One text of each form, and the reader of each.
TEXTS = {
    "npub": nip19.npub(KEY),
    "note": nip19.note(ID),
    "nprofile": nip19.nprofile(NPROFILES[1]),
    "nevent": nip19.nevent(NEVENTS[-1]),
    "naddr": nip19.naddr(NADDRS[0]),
}
READERS: dict[str, Callable[[str], object]] = {
    "npub": nip19.from_npub,
    "note": nip19.from_note,
    "nprofile": nip19.from_nprofile,
    "nevent": nip19.from_nevent,
    "naddr": nip19.from_naddr,
}


class RoundTrip(unittest.TestCase):
    def test_npub(self) -> None:
        for key in (KEY, OTHER):
            text = nip19.npub(key)
            self.assertTrue(text.startswith("npub1"))
            self.assertEqual(nip19.from_npub(text), key)

    def test_note(self) -> None:
        text = nip19.note(ID)
        self.assertTrue(text.startswith("note1"))
        self.assertEqual(nip19.from_note(text), ID)

    def test_nprofile(self) -> None:
        for profile in NPROFILES:
            with self.subTest(profile=profile):
                text = nip19.nprofile(profile)
                self.assertTrue(text.startswith("nprofile1"))
                self.assertEqual(nip19.from_nprofile(text), profile)

    def test_nevent(self) -> None:
        for event in NEVENTS:
            with self.subTest(event=event):
                text = nip19.nevent(event)
                self.assertTrue(text.startswith("nevent1"))
                self.assertEqual(nip19.from_nevent(text), event)

    def test_naddr(self) -> None:
        for address in NADDRS:
            with self.subTest(address=address):
                text = nip19.naddr(address)
                self.assertTrue(text.startswith("naddr1"))
                self.assertEqual(nip19.from_naddr(text), address)

    def test_each_text_reads_back_to_itself(self) -> None:
        self.assertEqual(nip19.npub(nip19.from_npub(TEXTS["npub"])), TEXTS["npub"])
        self.assertEqual(nip19.note(nip19.from_note(TEXTS["note"])), TEXTS["note"])
        self.assertEqual(nip19.nprofile(nip19.from_nprofile(TEXTS["nprofile"])), TEXTS["nprofile"])
        self.assertEqual(nip19.nevent(nip19.from_nevent(TEXTS["nevent"])), TEXTS["nevent"])
        self.assertEqual(nip19.naddr(nip19.from_naddr(TEXTS["naddr"])), TEXTS["naddr"])

    def test_a_relay_reads_back_in_its_normal_form(self) -> None:
        text = nip19.nprofile(nip19.Nprofile(KEY, ("WSS://Relay.Example:443",)))
        self.assertEqual(nip19.from_nprofile(text).relays, ("wss://relay.example",))


class Examples(unittest.TestCase):
    """NIP-19's own examples, copied into fixtures/nip19/ from the text its
    source names."""

    def test_the_source_is_named(self) -> None:
        self.assertTrue(EXAMPLES["source"].endswith("/19.md"))

    def test_npub(self) -> None:
        self.assertEqual(len(EXAMPLES["npub"]), 2)
        for example in EXAMPLES["npub"]:
            with self.subTest(text=example["text"]):
                self.assertEqual(nip19.from_npub(example["text"]), example["key"])
                self.assertEqual(nip19.npub(Key(example["key"])), example["text"])

    def test_nprofile(self) -> None:
        self.assertEqual(len(EXAMPLES["nprofile"]), 1)
        for example in EXAMPLES["nprofile"]:
            profile = nip19.Nprofile(Key(example["key"]), tuple(example["relays"]))
            with self.subTest(text=example["text"]):
                self.assertEqual(nip19.from_nprofile(example["text"]), profile)
                self.assertEqual(nip19.nprofile(profile), example["text"])


class Refused(unittest.TestCase):
    def assert_refused(self, read: Callable[[str], object], text: str) -> RefusedError:
        with self.assertRaises(RefusedError) as caught:
            read(text)
        if text:
            self.assertNotIn(text, str(caught.exception))
        return caught.exception

    def test_each_reader_refuses_every_other_form(self) -> None:
        for form, read in READERS.items():
            for other, text in TEXTS.items():
                if other != form:
                    with self.subTest(form=form, given=other):
                        self.assert_refused(read, text)

    def test_text_that_is_no_form(self) -> None:
        for form, read in READERS.items():
            text = TEXTS[form]
            broken = text[:-1] + ("q" if text[-1] != "q" else "p")
            given = (
                "",
                f"{form}1",
                broken,
                text[:-6],
                text.upper(),
                f" {text}",
                f"nostr:{text}",
                KEY,
                ID,
                f"{form}1{'q' * nip19.LONGEST}",
                text.replace("1", "2", 1),
            )
            for each in given:
                with self.subTest(form=form, given=each[:40]):
                    self.assert_refused(read, each)

    def test_a_value_of_the_wrong_size(self) -> None:
        cases = {
            "npub": (bech32("npub", bytes.fromhex(KEY)[:31]), bech32("npub", b"\0" * 33)),
            "note": (bech32("note", bytes.fromhex(ID)[:31]), bech32("note", b"")),
            "nprofile": (bech32("nprofile", tlv(1, b"wss://relay.example")),),
            "nevent": (bech32("nevent", tlv(0, bytes.fromhex(ID)) + tlv(3, b"\0\1")),),
            "naddr": (
                bech32("naddr", tlv(0, b"d") + tlv(2, bytes.fromhex(KEY))),
                bech32("naddr", tlv(0, b"d") + tlv(3, (30023).to_bytes(4, "big"))),
                bech32(
                    "naddr", tlv(0, b"d") + tlv(2, bytes.fromhex(KEY)) + tlv(3, (70000).to_bytes(4))
                ),
            ),
        }
        for form, texts in cases.items():
            for text in texts:
                with self.subTest(form=form, given=text[:40]):
                    self.assert_refused(READERS[form], text)

    def test_a_secret_key_is_named_by_its_shape_alone(self) -> None:
        for read in READERS.values():
            for shape in ("nsec", "ncryptsec"):
                with self.subTest(read=read.__name__, shape=shape):
                    error = self.assert_refused(read, FORMS[shape])
                    self.assertIn("secret key", str(error))

    def test_an_unknown_tlv_is_ignored(self) -> None:
        text = bech32("nprofile", tlv(0, bytes.fromhex(KEY)) + tlv(9, b"later"))
        self.assertEqual(nip19.from_nprofile(text), nip19.Nprofile(KEY))

    def test_a_text_longer_than_nostr_sdk_reads(self) -> None:
        self.assertEqual(nip19.LONGEST, 1023)
        cases = {
            "nprofile": (tlv(0, bytes.fromhex(KEY)), 1023, 1025),
            "nevent": (tlv(0, bytes.fromhex(ID)), 1023, 1025),
            "naddr": (NADDR, 1022, 1024),
        }
        for form, (data, longest, longer) in cases.items():
            with self.subTest(form=form):
                text = padded(form, data, longest)
                self.assertEqual(len(text), longest)
                READERS[form](text)
                text = padded(form, data, longer)
                self.assertEqual(len(text), longer)
                self.assert_refused(READERS[form], text)

    def test_a_relay_that_is_not_a_relay_url(self) -> None:
        """nostr-sdk skips such a relay in an nprofile and an naddr, and
        refuses an nevent that holds one."""
        for bad in (b"https://relay.example", b"relay.example", b"wss://", b"\xff\xfe"):
            with self.subTest(given=bad):
                text = bech32("nprofile", tlv(0, bytes.fromhex(KEY)) + tlv(1, bad))
                self.assertEqual(nip19.from_nprofile(text), nip19.Nprofile(KEY))
                text = bech32("naddr", NADDR + tlv(1, bad))
                self.assertEqual(nip19.from_naddr(text), nip19.Naddr(NADDRS[0].coordinate))
                text = bech32("nevent", tlv(0, bytes.fromhex(ID)) + tlv(1, bad))
                self.assert_refused(nip19.from_nevent, text)


class Writing(unittest.TestCase):
    """A value whose fields hold no form is refused, never written."""

    def test_a_key_or_id_that_is_not_hex(self) -> None:
        for bad in ("", KEY.upper(), KEY[:-2], "zz" * 32):
            with self.subTest(given=bad):
                with self.assertRaises(RefusedError):
                    nip19.npub(Key(bad))
                with self.assertRaises(RefusedError):
                    nip19.note(EventId(bad))
                with self.assertRaises(RefusedError):
                    nip19.nprofile(nip19.Nprofile(Key(bad)))
                with self.assertRaises(RefusedError):
                    nip19.nevent(nip19.Nevent(EventId(bad)))
                with self.assertRaises(RefusedError):
                    nip19.nevent(nip19.Nevent(ID, (), Key(bad)))

    def test_a_relay_that_is_not_a_relay_url(self) -> None:
        for bad in ("https://relay.example", "relay.example", ""):
            with self.subTest(given=bad):
                with self.assertRaises(RefusedError):
                    nip19.nprofile(nip19.Nprofile(KEY, (bad,)))
                with self.assertRaises(RefusedError):
                    nip19.nevent(nip19.Nevent(ID, (bad,)))
                with self.assertRaises(RefusedError):
                    nip19.naddr(nip19.Naddr(NADDRS[0].coordinate, (bad,)))

    def test_a_kind_out_of_range(self) -> None:
        for kind in (-1, 65536):
            with self.subTest(kind=kind), self.assertRaises(RefusedError):
                nip19.nevent(nip19.Nevent(ID, (), None, kind))

    def test_a_text_longer_than_nostr_sdk_reads(self) -> None:
        """Each relay more makes a longer text: each is written up to the
        longest nostr-sdk reads, and refused past it, with a message that
        says so."""
        values: dict[str, Callable[[tuple[str, ...]], str]] = {
            "nprofile": lambda relays: nip19.nprofile(nip19.Nprofile(KEY, relays)),
            "nevent": lambda relays: nip19.nevent(nip19.Nevent(ID, relays, KEY, 1)),
            "naddr": lambda relays: nip19.naddr(nip19.Naddr(NADDRS[0].coordinate, relays)),
        }
        for form, write in values.items():
            with self.subTest(form=form):
                relays = ("wss://relay.example/" + "x" * 200,) * 2
                written = 0
                for more in range(250):
                    try:
                        text = write((*relays, "wss://relay.example/" + "x" * more))
                    except RefusedError as error:
                        self.assertEqual(
                            str(error),
                            f"{form}: longer than 1023 characters, the most nostr-sdk reads",
                        )
                        break
                    self.assertLessEqual(len(text), nip19.LONGEST)
                    written = len(text)
                self.assertGreaterEqual(written, nip19.LONGEST - 1)

    def test_a_coordinate_that_is_not_one(self) -> None:
        for bad in ("", f"65536:{KEY}:d", f"1:{KEY}", "1:zz:d"):
            with self.subTest(given=bad), self.assertRaises(RefusedError):
                nip19.naddr(nip19.Naddr(Coordinate(bad)))


class Package(unittest.TestCase):
    def test_the_package_names_the_module(self) -> None:
        self.assertIs(fuzz.nip19, nip19)
        self.assertIn("nip19", fuzz.__all__)


if __name__ == "__main__":
    unittest.main()
