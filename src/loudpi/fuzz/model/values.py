"""The values of the model: one type per thing Fuzz names, and one parser each.

A value of one of these types has passed its parser, so code that holds a
Key knows it is 64 lowercase hex characters, and code that holds a
BitcoinAddress knows it is a script. Each parser returns its type or raises
RefusedError; nothing past the parsers checks a form again.

No parser echoes its input in an error, so a secret key passed by mistake
never shows in a message, a log or a traceback. An nsec, an ncryptsec, a WIF
or an extended private key gets a fixed refusal that names only its shape. A
secret key in hex cannot be told apart from a key, an id or a hash, and is
taken as one: never pass one where a key goes.

In the words the Fuzz text's glossary takes from others: a key is NIP-01's
pubkey, a file is named by its SHA-256, which is_the_file() checks bytes
against, a Bitcoin address is compared by its script, not its text, and a
coordinate is an addressable event's kind:key:d.
A string names a Bitcoin address only on one network, so its parser takes
the network whose chain is read; the script it returns names none.

nostr-sdk and bdkpython take most of the time the library takes to import,
so each loads in the first parser call that needs it.
"""

import hashlib
import re
from typing import TYPE_CHECKING, Final, Literal, NewType

if TYPE_CHECKING:
    import bdkpython


class FuzzError(Exception):
    """The base of every error loudpi-fuzz raises."""


class RefusedError(FuzzError, ValueError):
    """What the library was given is not one it reads: a text not the form its
    type requires, a Nostr event of a kind Fuzz reads that does not hold, or
    a transaction or block it cannot read. The message says why, and never
    holds the text given. The one error the library raises for what it
    reads, a URL or host the guard refuses among them."""


class OutOfTimeError(FuzzError, TimeoutError):
    """A call ran past its timeout before it had an answer. Every timeout the
    library raises is one, and also a builtin TimeoutError."""


class WrongTipError(FuzzError):
    """A term that reads the chain was asked of a View with no best chain:
    the walk from the chain tip did not reach the first block (Definitions And Test Vectors, Best
    chain and confirmed). Not a RefusedError, since nothing the client read was
    malformed."""


# A Nostr public key: NIP-01's pubkey, 64 lowercase hex characters.
Key = NewType("Key", str)
# A Nostr event id: 64 lowercase hex characters (NIP-01).
EventId = NewType("EventId", str)
# A file's SHA-256, 64 lowercase hex characters (Blossom's form).
FileHash = NewType("FileHash", str)
# A transaction id, 64 lowercase hex characters, in the byte order explorers show.
Txid = NewType("Txid", str)
# A block hash, 64 lowercase hex characters, in the byte order explorers show.
BlockHash = NewType("BlockHash", str)
# A whole number of sats, never below zero.
Sats = NewType("Sats", int)
# A Nostr event's created_at, in seconds (NIP-01).
Seconds = NewType("Seconds", int)
# An addressable event's kind:key:d (NIP-01); d is any text its key chose.
Coordinate = NewType("Coordinate", str)
# A Bitcoin address, held as its output script, so two spellings of one
# Bitcoin address are one value.
BitcoinAddress = NewType("BitcoinAddress", bytes)
# The Bitcoin network whose chain a Fuzz client reads, by the name Bitcoin
# Core gives its chain (-chain=main and so on). testnet3, which Bitcoin Core
# names test, is not one: its successor testnet4 is.
type BitcoinNetwork = Literal["main", "testnet4", "signet", "regtest"]
BITCOIN_NETWORKS: Final[tuple[BitcoinNetwork, ...]] = ("main", "testnet4", "signet", "regtest")

HEX64 = re.compile(r"[0-9a-f]{64}")
# NIP-01 kinds run from 0 to 65535.
KIND = re.compile(r"0|[1-9][0-9]{0,4}")
LARGEST_KIND = 65535


def bdk_network(chain: BitcoinNetwork) -> bdkpython.Network:
    """bdkpython's name for a network, whose strings name a Bitcoin address
    there (Definitions And Test Vectors, Bitcoin address): bc, 0x00 and 0x05
    on mainnet; tb, 0x6f and 0xc4 on testnet4 and signet, which share them.
    The text names no regtest strings; these are Bitcoin Core's, bcrt, 0x6f
    and 0xc4, as every regtest tool writes them."""
    import bdkpython

    return {
        "main": bdkpython.Network.BITCOIN,
        "testnet4": bdkpython.Network.TESTNET4,
        "signet": bdkpython.Network.SIGNET,
        "regtest": bdkpython.Network.REGTEST,
    }[chain]


# The prefixes of a BIP-32 extended private key, in base58check: xprv and
# tprv, and the SLIP-132 forms that wallets still print.
EXTENDED_PRIVATE: Final[tuple[str, ...]] = (
    "xprv", "tprv", "yprv", "zprv", "uprv", "vprv", "Yprv", "Zprv", "Uprv", "Vprv",
)  # fmt: skip
# A WIF private key as wallets print it, in base58: 51 characters from 5
# (mainnet) or 9 (test networks), or 52 from K or L (mainnet) or c (test
# networks) for a compressed key.
WIF = re.compile(r"[59][1-9A-HJ-NP-Za-km-z]{50}|[KLc][1-9A-HJ-NP-Za-km-z]{51}")


def secret_shape(text: str) -> str | None:
    """The name of the secret key form text has, or None: an nsec (NIP-19),
    an ncryptsec (NIP-49), a WIF private key, or an extended private key
    (BIP-32). A secret key in hex has no shape of its own."""
    folded = text.strip().lower()
    if folded.startswith("nsec1"):
        return "an nsec"
    if folded.startswith("ncryptsec1"):
        return "an ncryptsec"
    if text.strip().startswith(EXTENDED_PRIVATE):
        return "an extended private key"
    if WIF.fullmatch(text.strip()):
        return "a WIF private key"
    return None


def refused(what: str, text: str, form: str) -> RefusedError:
    """The refusal of text as a what, which never holds the text: a secret
    key's form is named by its shape alone, anything else by the form a what
    takes. Raise it from None, so no error it follows shows either."""
    shape = secret_shape(text)
    if shape is not None:
        return RefusedError(f"{what}: this is {shape}, a secret key, and never goes here")
    return RefusedError(f"{what}: not {form}")


def hex64(text: str, what: str) -> str:
    if not HEX64.fullmatch(text):
        raise refused(what, text, "64 lowercase hex characters") from None
    return text


def key(text: str) -> Key:
    """A Nostr public key, given as 64 lowercase hex characters or an npub, which
    nostr-sdk reads; or RefusedError. A secret key in hex passes as a key, as
    nothing tells the two apart: never pass one here."""
    if HEX64.fullmatch(text):
        return Key(text)
    if text.lower().startswith("npub1"):
        from nostr_sdk import NostrSdkError, PublicKey

        try:
            return Key(PublicKey.parse(text).to_hex())
        except NostrSdkError, UnicodeEncodeError:
            pass
    raise refused("key", text, "64 lowercase hex characters or an npub") from None


def event_id(text: str) -> EventId:
    """An event id, or RefusedError."""
    return EventId(hex64(text, "event id"))


def file_hash(text: str) -> FileHash:
    """A file hash, or RefusedError."""
    return FileHash(hex64(text, "file hash"))


def is_the_file(data: bytes, file: FileHash) -> bool:
    """Whether data is the file named by its hash: its SHA-256 is that hash
    (Definitions And Test Vectors, File). A part of the file, or any other bytes, is not."""
    return hashlib.sha256(data).hexdigest() == file


def txid(text: str) -> Txid:
    """A transaction id, or RefusedError."""
    return Txid(hex64(text, "txid"))


def block_hash(text: str) -> BlockHash:
    """A block hash, or RefusedError."""
    return BlockHash(hex64(text, "block hash"))


def bitcoin_network(text: str) -> BitcoinNetwork:
    """A Bitcoin network by Bitcoin Core's name for its chain, or RefusedError."""
    for network in BITCOIN_NETWORKS:
        if text == network:
            return network
    raise refused("Bitcoin network", text, "main, testnet4, signet or regtest") from None


def sats(number: int) -> Sats:
    """A number of sats, or RefusedError."""
    if type(number) is not int or number < 0:
        raise RefusedError("sats: not a whole number of at least 0") from None
    return Sats(number)


def bitcoin_address(text: str, chain: BitcoinNetwork) -> BitcoinAddress:
    """The script a string names on the network whose chain is read, or
    RefusedError (Definitions And Test Vectors, Bitcoin address): a segwit
    string of any witness version (bech32 for version 0, bech32m for the
    others) with the network's human-readable part, or a P2PKH or P2SH
    base58check string with the network's version byte. A string of another
    network names no Bitcoin address, a tb1 string read on mainnet among them.
    bdkpython reads it."""
    import bdkpython

    try:
        found = bdkpython.Address(text, bdk_network(chain))
    except bdkpython.AddressParseError, UnicodeEncodeError:
        raise refused("Bitcoin address", text, f"a Bitcoin address on {chain}") from None
    return BitcoinAddress(found.script_pubkey().to_bytes())


# The kinds of script that are a Bitcoin address: witness is a segwit program
# of another version or size.
type ScriptType = Literal["p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr", "witness"]


def script_type(address: BitcoinAddress) -> ScriptType | None:
    """The kind of script address is, or None for a script no Bitcoin
    address string names, an OP_RETURN among them."""
    if len(address) == 25 and address[:3] == b"\x76\xa9\x14" and address[23:] == b"\x88\xac":
        return "p2pkh"
    if len(address) == 23 and address[:2] == b"\xa9\x14" and address[22:] == b"\x87":
        return "p2sh"
    program = _witness_program(address)
    if program is None:
        return None
    version, size = program
    if version == 0:
        return "p2wpkh" if size == 20 else "p2wsh"
    return "p2tr" if version == 1 and size == 32 else "witness"


def _witness_program(address: BitcoinAddress) -> tuple[int, int] | None:
    """The version and size of a segwit program (BIP-141), or None."""
    if len(address) < 4 or len(address) != address[1] + 2 or not 2 <= address[1] <= 40:
        return None
    opcode = address[0]
    version = 0 if opcode == 0 else opcode - 0x50 if 0x51 <= opcode <= 0x60 else None
    if version is None or (version == 0 and address[1] not in (20, 32)):
        return None
    return version, address[1]


def address_text(address: BitcoinAddress, chain: BitcoinNetwork) -> str:
    """The string that names address on chain's network (Definitions And Test
    Vectors, Bitcoin address): bech32 in lower case for a segwit program,
    base58check for P2PKH and P2SH; or RefusedError for a script no string
    names. bdkpython writes it."""
    if script_type(address) is None:
        raise RefusedError("Bitcoin address: not a script a string names")
    import bdkpython

    script = bdkpython.Script(bytes(address))
    try:
        return str(bdkpython.Address.from_script(script, bdk_network(chain)))
    except bdkpython.FromScriptError:
        raise RefusedError("Bitcoin address: not a script a string names") from None


def coordinate(text: str) -> Coordinate:
    """The coordinate given as kind:key:d, or RefusedError."""
    parts = text.split(":", 2)
    if len(parts) != 3 or not KIND.fullmatch(parts[0]) or int(parts[0]) > LARGEST_KIND:
        raise refused("coordinate", text, "kind:key:d") from None
    if not HEX64.fullmatch(parts[1]):
        raise refused("coordinate", parts[1], "kind:key:d with a key") from None
    return Coordinate(text)


def coordinate_of(kind: int, signer: Key, d: str) -> Coordinate:
    """The coordinate of the addressable event of kind, signed by signer, with d."""
    return coordinate(f"{kind}:{signer}:{d}")


def parts_of(at: Coordinate) -> tuple[int, Key, str]:
    """The kind, key and d of a coordinate."""
    kind, signer, d = at.split(":", 2)
    return int(kind), Key(signer), d
