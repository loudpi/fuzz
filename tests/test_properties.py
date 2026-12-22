"""What holds of any input, however made: a parser gives a value that writes
back to the text or bytes it read, or raises FuzzError, and nothing else; and
no changed bit of a BIP-322 signature, its message or its address verifies.

Hypothesis makes the inputs, the same ones on every run. FUZZ_CASES=50 makes
50 times as many, at random:

    FUZZ_CASES=50 uv run python -m unittest tests.test_properties
"""

import base64
import contextlib
import json
import os
import secrets
import socketserver
import threading
import unittest
from collections.abc import Callable
from pathlib import Path

from hypothesis import example, given, settings
from hypothesis import strategies as st

from loudpi import fuzz
from loudpi.fuzz import _timestamps, bip340, nip19, psbt, wire
from loudpi.fuzz.adapters import esplora
from loudpi.fuzz.events import nip01
from loudpi.fuzz.model import bip322, events, values
from loudpi.fuzz.model.values import BitcoinAddress, FuzzError, Key, RefusedError

from .test_keys import BECH32, NPUB, bech32

ROOT = Path(__file__).resolve().parent.parent
# One signature of each form and address type, by one key made for this file.
# Bitcoin Core's script verification takes each full and simple one, and
# libsecp256k1's key recovery each Legacy one.
FORMS = json.loads((ROOT / "fixtures" / "bip322" / "every-form.json").read_text(encoding="utf-8"))
MESSAGE = FORMS.pop("message").encode()

PAYMENTS = json.loads((ROOT / "fixtures" / "payments" / "psbt.json").read_text(encoding="utf-8"))
STAMPS = json.loads((ROOT / "fixtures" / "timestamps" / "events.json").read_text(encoding="utf-8"))
PSBT = base64.b64decode(PAYMENTS["p2tr"]["psbt"])
PROOF = base64.b64decode(STAMPS["A.timestamp"]["content"])

TIMES = int(os.environ.get("FUZZ_CASES", "1"))


def cases(count: int) -> settings:
    return settings(
        max_examples=count * TIMES, deadline=None, database=None, derandomize=TIMES == 1
    )


def flipped(data: bytes, bit: int) -> bytes:
    found = bytearray(data)
    found[bit // 8] ^= 1 << bit % 8
    return bytes(found)


def parts(name: str) -> tuple[BitcoinAddress, str, bytes]:
    """The address of a signature in FORMS, its prefix and its bytes."""
    script, signature = FORMS[name]
    prefix = signature[:3] if signature[:3] in ("smp", "ful") else ""
    return (
        BitcoinAddress(bytes.fromhex(script)),
        prefix,
        base64.b64decode(signature.removeprefix(prefix)),
    )


def text(prefix: str, data: bytes) -> str:
    return prefix + base64.b64encode(data).decode()


class Signatures(unittest.TestCase):
    def test_each_form_holds_as_signed(self) -> None:
        for name, (_, signature) in FORMS.items():
            with self.subTest(name):
                self.assertTrue(bip322.signs_bitcoin(parts(name)[0], MESSAGE, signature))

    @cases(200)
    @given(st.sampled_from(sorted(FORMS)), st.sampled_from("sma"), st.integers(0, 1 << 16))
    def test_no_flipped_bit_holds(self, name: str, part: str, at: int) -> None:
        address, prefix, data = parts(name)
        message = MESSAGE
        if part == "s":
            data = flipped(data, at % (8 * len(data)))
        elif part == "m":
            message = flipped(message, at % (8 * len(message)))
        else:
            address = BitcoinAddress(flipped(address, at % (8 * len(address))))
        self.assertFalse(bip322.signs_bitcoin(address, message, text(prefix, data)))

    def test_one_signature_has_one_text(self) -> None:
        address, prefix, data = parts("simple p2wpkh")
        # The stack's count and its first item's length, each in three bytes
        # for one, which Bitcoin Core's reader refuses.
        for longer in (
            b"\xfd" + data[:1] + b"\0" + data[1:],
            data[:1] + b"\xfd" + data[1:2] + b"\0" + data[2:],
            data + b"\0",
        ):
            with self.subTest(longer[:4]):
                self.assertFalse(bip322.signs_bitcoin(address, MESSAGE, text(prefix, longer)))
        # Base64's last character before a = holds bits that name no byte.
        found = 0
        for name in FORMS:
            address, prefix, data = parts(name)
            whole = text(prefix, data)
            if whole.endswith("="):
                found += 1
                last = whole.rstrip("=")
                spare = chr(ord(last[-1]) + 1)
                other = last[:-1] + spare + whole[len(last) :]
                self.assertEqual(base64.b64decode(other.removeprefix(prefix)), data)
                with self.subTest(name):
                    self.assertFalse(bip322.signs_bitcoin(address, MESSAGE, other))
        self.assertGreater(found, 0)

    @cases(150)
    @given(
        st.sampled_from(sorted(FORMS)),
        st.sampled_from(("", "smp", "ful")),
        st.one_of(st.text(max_size=80), st.binary(max_size=200).map(lambda b: text("", b))),
    )
    @example("simple p2wpkh", "", "\u00e9")
    @example("simple p2wpkh", "smp", "\ud800")
    def test_any_text_is_answered(self, name: str, prefix: str, body: str) -> None:
        self.assertFalse(bip322.signs_bitcoin(parts(name)[0], MESSAGE, prefix + body))

    def test_a_record_with_any_bip322_text_is_an_event_that_does_not_hold(self) -> None:
        signer = fuzz.NsecSigner(secrets.token_hex(32))
        address = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        for signature in ("\u00e9", "smp\u00e9", "ful\u00e9"):
            with self.subTest(signature):
                record = signer.sign(
                    {
                        "pubkey": signer.key,
                        "created_at": 1_790_000_000,
                        "kind": 3740,
                        "tags": [["bitcoin", address], ["bip322", signature]],
                        "content": "",
                    }
                )
                self.assertIsNone(nip01.problem(record))
                self.assertIsNone(events.held(record, "signet"))


class Events(unittest.TestCase):
    def test_a_signed_event_with_an_empty_tag_does_not_hold(self) -> None:
        # A private key of 1, whose public key is BIP-340's generator.
        event = {
            "pubkey": f"{bip340.G[0]:064x}",
            "created_at": 1_790_000_000,
            "kind": 1,
            "content": "",
        }
        for tags, holds in (([["t"]], True), ([[]], False)):
            signed = {**event, "tags": tags}
            signed["id"] = id = nip01.event_id(signed)
            # The nonce is 1 too, so R is G and s is 1 + e.
            point = bip340.G[0].to_bytes(32, "big")
            challenge = bip340.tagged_hash("BIP0340/challenge", point + point + bytes.fromhex(id))
            s = (1 + int.from_bytes(challenge, "big")) % bip340.n
            signed["sig"] = f"{bip340.G[0]:064x}{s:064x}"
            with self.subTest(tags):
                self.assertEqual(nip01.verify(signed), holds)


def reads(parse: Callable[[str], object], given: str) -> object | None:
    """What parse gives, None for a FuzzError; another error fails the test."""
    try:
        return parse(given)
    except FuzzError:
        return None


KEYS = st.just(values.key(NPUB))
RELAYS = st.lists(
    st.sampled_from(("wss://relay.example", "ws://127.0.0.1:7777/nostr")), max_size=3, unique=True
).map(tuple)
IDS = st.binary(min_size=32, max_size=32).map(lambda b: values.event_id(b.hex()))


class Nip19(unittest.TestCase):
    @cases(150)
    @given(IDS, RELAYS, st.one_of(st.none(), KEYS), st.one_of(st.none(), st.integers(0, 65535)))
    def test_what_is_written_reads_back(
        self,
        id: values.EventId,
        relays: tuple[str, ...],
        author: Key | None,
        kind: int | None,
    ) -> None:
        event = nip19.Nevent(id, relays, author, kind)
        self.assertEqual(nip19.from_nevent(nip19.nevent(event)), event)
        self.assertEqual(nip19.from_note(nip19.note(id)), id)

    @cases(200)
    @given(st.data())
    def test_a_changed_text_is_refused(self, data: st.DataObject) -> None:
        key = values.key(NPUB)
        whole, read = data.draw(
            st.sampled_from(
                (
                    (NPUB, nip19.from_npub),
                    (nip19.note(values.event_id("ab" * 32)), nip19.from_note),
                    (nip19.nprofile(nip19.Nprofile(key)), nip19.from_nprofile),
                    (nip19.nevent(nip19.Nevent(values.event_id("cd" * 32))), nip19.from_nevent),
                )
            )
        )
        at = data.draw(st.integers(0, len(whole) - 1))
        put = data.draw(st.one_of(st.characters(), st.sampled_from("\ud800\u00e9" + BECH32)))
        changed = whole[:at] + put + whole[at + 1 :]
        if changed != whole:
            self.assertIsNone(reads(read, changed))
            self.assertIsNone(reads(fuzz.key, changed))

    def test_a_bech32m_checksum_is_refused(self) -> None:
        # NIP-19 is bech32, whose checksum ends in 1; bech32m's in this.
        turn = 1 ^ 0x2BC830A3
        for prefix, read in (("npub", nip19.from_npub), ("note", nip19.from_note)):
            right = bech32(prefix, bytes.fromhex(values.key(NPUB)))
            end = [BECH32.index(c) ^ turn >> 5 * (5 - i) & 31 for i, c in enumerate(right[-6:])]
            with self.subTest(prefix):
                self.assertIsNotNone(reads(read, right))
                self.assertIsNone(reads(read, right[:-6] + "".join(BECH32[v] for v in end)))


class Bytes(unittest.TestCase):
    @cases(150)
    @given(st.integers(0, 2**64 - 1), st.binary(max_size=9))
    @example(0, b"\xfd\x02\x00")
    def test_a_compact_size_reads_from_its_shortest_form_alone(self, n: int, raw: bytes) -> None:
        self.assertEqual(wire.Reader(wire.varint(n)).varint(), n)
        reader = wire.Reader(raw)
        try:
            found = reader.varint()
        except RefusedError:
            return
        self.assertEqual(wire.varint(found), raw[: reader.at])

    @cases(200)
    @given(st.data())
    def test_a_transaction_writes_back_or_is_refused(self, data: st.DataObject) -> None:
        _, _, whole = parts("full p2pkh")  # a to_sign with no witness
        self.assertEqual(wire.read(whole).raw, whole)
        at = data.draw(st.integers(0, len(whole) - 1))
        size = data.draw(st.integers(0, 4))
        raw = whole[:at] + data.draw(st.binary(max_size=4)) + whole[at + size :]
        try:
            found = wire.read(raw)
        except RefusedError:
            return
        if raw[4] != 0:  # not a witness's flag
            self.assertEqual(found.raw, raw)

    @cases(200)
    @given(st.data())
    def test_a_changed_psbt_or_proof_reads_or_is_a_fuzzerror(self, data: st.DataObject) -> None:
        read, whole = data.draw(st.sampled_from(((psbt.decode, PSBT), (_timestamps.parse, PROOF))))
        at = data.draw(st.integers(0, len(whole) - 1))
        size = data.draw(st.integers(0, 4))
        with contextlib.suppress(FuzzError):
            read(whole[:at] + data.draw(st.binary(max_size=4)) + whole[at + size :])

    @cases(200)
    @given(st.one_of(st.text(max_size=120), st.binary(max_size=300).map(lambda b: text("", b))))
    @example("\ud800")
    def test_nothing_but_a_fuzzerror_leaves_a_reader_of_text(self, given: str) -> None:
        for read in (
            lambda t: values.bitcoin_address(t, "main"),
            lambda t: _timestamps.read(t, "ab" * 32),
            fuzz.key,
        ):
            reads(read, given)


class Answer(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        with contextlib.suppress(OSError):
            self.request.recv(65536)
            self.request.sendall(
                b"HTTP/1.1 302 Found\r\nLocation: http://[\r\nContent-Length: 0\r\n\r\n"
            )


class ChainServer(unittest.TestCase):
    def test_a_redirect_to_no_url_is_an_esplora_error(self) -> None:
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Answer) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                chain = fuzz.Esplora(f"http://127.0.0.1:{server.server_address[1]}")
                with self.assertRaises(esplora.EsploraError):
                    chain.tip(5)
            finally:
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
