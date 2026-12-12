"""Keys and the strings that name them: a Nostr key as hex or npub, which
nostr-sdk reads; the Bitcoin address strings of BIP 173 and BIP 350 and
base58check, which bdkpython reads under values.bitcoin_address(); and a
secret key, which never shows in what a parser refuses it with."""

import hashlib
import logging
import traceback
import unittest
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from loudpi.fuzz import bip340
from loudpi.fuzz.events import nip01
from loudpi.fuzz.model import events, values

ROOT = Path(__file__).resolve().parent.parent

# The cassius66 pair, confirmed with nak decode on 2026-10-12.
NPUB = "npub19psxq9kasf3jjzrkyzy44vklstqmzwee97nlq4ktur3fhptfgusqtpguym"
HEX = "28606016dd826329087620895ab2df82c1b13b392fa7f056cbe0e29b85694720"

# The example pair in NIP-19.
NIP19_NPUB = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
NIP19_HEX = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"

# Encoders for the tests alone, to build strings the library must read or
# refuse: the library reads them through nostr-sdk and bdkpython.
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def bits(data: bytes) -> list[int]:
    """The bytes as 5-bit groups, padded, as bech32 holds them."""
    number = int.from_bytes(data, "big") << (-len(data) * 8 % 5)
    count = -(-len(data) * 8 // 5)
    return [(number >> (5 * (count - 1 - at))) & 31 for at in range(count)]


def bech32(hrp: str, data: bytes) -> str:
    """Bech32 (BIP-173) of any bytes, to build strings that decode but must not read."""

    def polymod(values: list[int]) -> int:
        check = 1
        for value in values:
            top = check >> 25
            check = (check & 0x1FFFFFF) << 5 ^ value
            for at, factor in enumerate(
                (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
            ):
                check ^= factor if (top >> at) & 1 else 0
        return check

    data5 = bits(data)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    mod = polymod(expanded + data5 + [0] * 6) ^ 1
    checksum = [(mod >> 5 * (5 - at)) & 31 for at in range(6)]
    return hrp + "1" + "".join(BECH32[value] for value in data5 + checksum)


def base58check(payload: bytes) -> str:
    """Base58check of payload, its version byte first."""
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    number, text = int.from_bytes(raw, "big"), ""
    while number:
        number, rest = divmod(number, 58)
        text = BASE58[rest] + text
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + text


def off_curve() -> str:
    """The smallest x for which no point exists on the curve."""
    x = 1
    while bip340.lift_x(x) is not None:
        x += 1
    return x.to_bytes(32, "big").hex()


class Npub(unittest.TestCase):
    def test_round_trip_of_the_cassius66_pair(self) -> None:
        self.assertEqual(nip01.npub(HEX), NPUB)
        self.assertEqual(nip01.nostr_key(NPUB), HEX)

    def test_nip19_example(self) -> None:
        self.assertEqual(nip01.npub(NIP19_HEX), NIP19_NPUB)
        self.assertEqual(nip01.nostr_key(NIP19_NPUB), NIP19_HEX)

    def test_the_test_encoder_writes_the_npub(self) -> None:
        self.assertEqual(bech32("npub", bytes.fromhex(HEX)), NPUB)

    def test_npub_of_upper_hex(self) -> None:
        self.assertEqual(nip01.npub(HEX.upper()), NPUB)

    def test_npub_refuses_bad_keys(self) -> None:
        for key in (off_curve(), HEX[:-2], HEX + "00", "zz" * 32):
            with self.subTest(key=key), self.assertRaises(ValueError):
                nip01.npub(key)

    def test_an_npub_with_a_bad_checksum_is_refused(self) -> None:
        broken = NPUB[:-1] + ("q" if NPUB[-1] != "q" else "p")
        with self.assertRaises(ValueError):
            nip01.nostr_key(broken)

    def test_other_prefixes_are_refused(self) -> None:
        for hrp in ("nsec", "note", "nprofile", "bc"):
            with self.subTest(hrp=hrp), self.assertRaises(ValueError):
                nip01.nostr_key(bech32(hrp, bytes.fromhex(HEX)))

    def test_wrong_sizes_and_keys_off_the_curve_are_refused(self) -> None:
        for data in (
            bytes.fromhex(HEX)[:31],
            bytes.fromhex(HEX) + b"\0",
            b"",
            bytes.fromhex(off_curve()),
        ):
            with self.subTest(size=len(data)), self.assertRaises(ValueError):
                nip01.nostr_key(bech32("npub", data))


class NostrKey(unittest.TestCase):
    """nip01.nostr_key() reads a key as a person types it: hex in any case or
    an npub, space around it ignored, on the curve."""

    def test_lowercase_hex_passes_through(self) -> None:
        self.assertEqual(nip01.nostr_key(HEX), HEX)

    def test_upper_hex_becomes_lowercase(self) -> None:
        self.assertEqual(nip01.nostr_key(HEX.upper()), HEX)

    def test_npub_becomes_hex(self) -> None:
        self.assertEqual(nip01.nostr_key(NPUB), HEX)
        self.assertEqual(nip01.nostr_key(NPUB.upper()), HEX)

    def test_surrounding_whitespace_is_ignored(self) -> None:
        self.assertEqual(nip01.nostr_key(f"  {NPUB}\n"), HEX)
        self.assertEqual(nip01.nostr_key(f" {HEX} "), HEX)

    def test_rejects_a_key_off_the_curve(self) -> None:
        with self.assertRaises(ValueError):
            nip01.nostr_key(off_curve())

    def test_rejects_x_beyond_the_field(self) -> None:
        with self.assertRaises(ValueError):
            nip01.nostr_key(bip340.p.to_bytes(32, "big").hex())

    def test_rejects_short_and_long_keys(self) -> None:
        for key in (HEX[:-2], HEX[:-1], HEX + "00", "", NPUB[:-1]):
            with self.subTest(key=key), self.assertRaises(ValueError):
                nip01.nostr_key(key)

    def test_rejects_non_hex(self) -> None:
        for key in ("g" * 64, "0x" + HEX[2:]):
            with self.subTest(key=key), self.assertRaises(ValueError):
                nip01.nostr_key(key)

    def test_rejects_an_nsec(self) -> None:
        with self.assertRaises(ValueError):
            nip01.nostr_key(bech32("nsec", bytes.fromhex(HEX)))

    def test_values_key_reads_an_npub(self) -> None:
        self.assertEqual(values.key(NPUB), HEX)
        with self.assertRaises(values.RefusedError):
            values.key(NPUB[:-1])


VALID_ADDRESS: dict[str, tuple[values.BitcoinNetwork, str]] = {
    "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4": ("main", "p2wpkh"),
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7": ("signet", "p2wsh"),
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y": (
        "main",
        "witness",
    ),
    "BC1SW50QGDZ25J": ("main", "witness"),
    "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c": ("testnet4", "p2tr"),
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0": ("main", "p2tr"),
}
INVALID_ADDRESS = [
    "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
    "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
    "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
    "bc1pw5dgrnzv",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
    "bc1gmk9yu",
]
# The first Bitcoin address, from the genesis coinbase, and its hash160.
GENESIS_ADDRESS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
GENESIS_HASH160 = "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
# The BIP 173 P2WSH example: a 1-of-1 multisig script on the generator point.
GENERATOR_SCRIPT = "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac"


class BitcoinAddress(unittest.TestCase):
    """The checksummed strings under values.bitcoin_address() (Definitions And
    Test Vectors, Bitcoin address): BIP 173's and BIP 350's vectors, and
    base58check."""

    def test_valid_segwit_addresses(self) -> None:
        for address, (network, kind) in VALID_ADDRESS.items():
            with self.subTest(address=address):
                found = values.bitcoin_address(address, network)
                self.assertEqual(values.script_type(found), kind)

    def test_invalid_segwit_addresses(self) -> None:
        for address in INVALID_ADDRESS:
            for network in values.BITCOIN_NETWORKS:
                with self.subTest(address=address, network=network):
                    with self.assertRaises(values.RefusedError):
                        values.bitcoin_address(address, network)

    def test_base58check(self) -> None:
        found = values.bitcoin_address(GENESIS_ADDRESS, "main")
        self.assertEqual(values.script_type(found), "p2pkh")
        self.assertEqual(found[3:23].hex(), GENESIS_HASH160)
        self.assertEqual(base58check(bytes.fromhex("00" + GENESIS_HASH160)), GENESIS_ADDRESS)

    def test_a_tb_string_is_read_on_testnet4_and_signet_alone(self) -> None:
        text = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        for network in values.BITCOIN_NETWORKS:
            with self.subTest(network=network):
                if network in ("testnet4", "signet"):
                    self.assertEqual(
                        values.script_type(values.bitcoin_address(text, network)), "p2wpkh"
                    )
                else:
                    with self.assertRaises(values.RefusedError):
                        values.bitcoin_address(text, network)

    def test_base58check_test_versions(self) -> None:
        for version, kind in ((0x6F, "p2pkh"), (0xC4, "p2sh")):
            address = base58check(bytes([version]) + bytes.fromhex(GENESIS_HASH160))
            for network in ("testnet4", "signet", "regtest"):
                with self.subTest(address=address, network=network):
                    found = values.bitcoin_address(address, network)
                    self.assertEqual(values.script_type(found), kind)

    def test_base58check_refuses_bad_strings(self) -> None:
        broken = GENESIS_ADDRESS[:-1] + ("b" if GENESIS_ADDRESS[-1] != "b" else "c")
        unknown = base58check(b"\x30" + bytes.fromhex(GENESIS_HASH160))
        short = base58check(b"\x00" + bytes(19))
        for address in (broken, unknown, short, "0OIl", "", "1" * 121):
            with self.subTest(address=address[:12]), self.assertRaises(values.RefusedError):
                values.bitcoin_address(address, "main")


class P2wsh(unittest.TestCase):
    def test_bip173_example(self) -> None:
        program = hashlib.sha256(bytes.fromhex(GENERATOR_SCRIPT)).digest()
        script = values.BitcoinAddress(b"\x00\x20" + program)
        self.assertEqual(values.script_type(script), "p2wsh")
        self.assertEqual(
            values.address_text(script, "signet"),
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        )
        self.assertEqual(
            values.address_text(script, "main"),
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        )
        self.assertTrue(values.address_text(script, "regtest").startswith("bcrt1q"))


# A secret key in each form a caller may hold one. The key is BIP-340's
# first test vector's, public, so no real key is in this file. The ncryptsec
# has NIP-49's shape (version 2, log_n, salt, nonce, key security byte,
# ciphertext); no parser here decrypts one, so its text is the secret.
SECRET = bytes.fromhex("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")
OTHER_SECRET = bytes.fromhex("c90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b14e5c9")


def secret_forms(secret: bytes) -> dict[str, str]:
    """The secret as hex, nsec (NIP-19), ncryptsec (NIP-49), WIF and an
    extended private key (BIP-32), on mainnet and the test networks."""
    ncryptsec = bytes([2, 16]) + secret[:16] + secret[:24] + b"\x00" + secret + secret[:16]
    chain_code = bytes(32)
    return {
        "hex": secret.hex(),
        "nsec": bech32("nsec", secret),
        "ncryptsec": bech32("ncryptsec", ncryptsec),
        "wif": base58check(b"\x80" + secret + b"\x01"),
        "wif uncompressed": base58check(b"\x80" + secret),
        "wif test": base58check(b"\xef" + secret + b"\x01"),
        "xprv": base58check(bytes.fromhex("0488ade4") + bytes(9) + chain_code + b"\x00" + secret),
        "tprv": base58check(bytes.fromhex("04358394") + bytes(9) + chain_code + b"\x00" + secret),
    }


FORMS = secret_forms(SECRET)
# What must never show: each form, and the secret's hex in either case,
# which the nsec, WIF and xprv hold inside them.
NEEDLES = (*FORMS.values(), SECRET.hex(), SECRET.hex().upper())


def raw_event(field: str, text: str) -> dict[str, object]:
    """A deletion request, a kind Fuzz reads, with text in one field."""
    raw: dict[str, object] = {
        "id": "00" * 32,
        "pubkey": "00" * 32,
        "created_at": 0,
        "kind": events.DELETION_REQUEST,
        "tags": [],
        "content": "",
        "sig": "00" * 64,
    }
    raw[field] = text
    return raw


def address_on(network: values.BitcoinNetwork) -> Callable[[str], object]:
    """values.bitcoin_address on one network."""
    return lambda text: values.bitcoin_address(text, network)


# Each parser of text a caller passes in, and whether it may take a secret's
# hex: one cannot be told apart from a key, an id or a hash, so the docs say
# never to pass one where a key goes.
PARSERS: dict[str, tuple[Callable[[str], object], bool]] = {
    "values.key": (values.key, True),
    "values.event_id": (values.event_id, True),
    "values.file_hash": (values.file_hash, True),
    "values.txid": (values.txid, True),
    "values.block_hash": (values.block_hash, True),
    "values.bitcoin_network": (values.bitcoin_network, False),
    "values.coordinate": (values.coordinate, False),
    "values.coordinate, key part": (lambda text: values.coordinate(f"39741:{text}:d"), True),
    **{
        f"values.bitcoin_address on {network}": (address_on(network), False)
        for network in values.BITCOIN_NETWORKS
    },
    "nip01.nostr_key": (nip01.nostr_key, True),
    "nip01.npub": (nip01.npub, True),
    "events.event, id": (lambda text: events.event(raw_event("id", text), "main"), False),
    "events.event, pubkey": (
        lambda text: events.event(raw_event("pubkey", text), "main"),
        False,
    ),
}


@contextmanager
def logs() -> Iterator[list[str]]:
    """Every record logged while inside, at DEBUG and up, as formatted."""
    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(self.format(record))

    root = logging.getLogger()
    handler, level = Keep(logging.DEBUG), root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield lines
    finally:
        root.removeHandler(handler)
        root.setLevel(level)


def shown(error: BaseException) -> list[str]:
    """Each way an error shows: str, repr, format, its args and its traceback."""
    return [
        str(error),
        repr(error),
        format(error),
        repr(error.args),
        "".join(traceback.format_exception(error)),
    ]


class ASecretNeverShows(unittest.TestCase):
    """A secret key never shows in what a parser refuses it with: not in the
    error's str, repr or args, its traceback with any error it chains, or any
    log line."""

    def test_no_parser_shows_a_secret_it_is_fed(self) -> None:
        for name, (parse, takes_hex) in PARSERS.items():
            for form, text in FORMS.items():
                with self.subTest(parser=name, form=form), logs() as lines:
                    try:
                        parse(text)
                    except Exception as error:
                        seen = [*shown(error), *lines]
                    else:
                        self.assertTrue(form == "hex" and takes_hex, "took a secret")
                        seen = lines
                    for needle in NEEDLES:
                        for text_seen in seen:
                            self.assertNotIn(needle.lower(), text_seen.lower())

    def test_a_secret_is_refused_by_its_shape_alone(self) -> None:
        # The refusal names the form, the same for any secret of that form.
        shapes = {
            "nsec": "nsec",
            "ncryptsec": "ncryptsec",
            "wif": "WIF",
            "wif uncompressed": "WIF",
            "wif test": "WIF",
            "xprv": "extended private key",
            "tprv": "extended private key",
        }
        others = secret_forms(OTHER_SECRET)
        parsers = [name for name in PARSERS if name.startswith("values.")]
        for name in parsers:
            parse = PARSERS[name][0]
            for form, shape in shapes.items():
                with self.subTest(parser=name, form=form):
                    with self.assertRaises(values.RefusedError) as one:
                        parse(FORMS[form])
                    with self.assertRaises(values.RefusedError) as other:
                        parse(others[form])
                    self.assertEqual(str(one.exception), str(other.exception))
                    self.assertIn(shape, str(one.exception))
                    self.assertTrue(one.exception.__suppress_context__)


if __name__ == "__main__":
    unittest.main()
