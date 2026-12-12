"""NIP-03 OpenTimestamps proofs of publication event ids, checked against block headers.

A kind 1040 event names an event id in its e tag and carries an .ots file,
base64, as its content. parse() reads the file: the header, the sha256 file
digest and the timestamp tree after it. check() then holds the proof to the
event id and to block headers read from Esplora.

- The file digest must equal the event id.
- Replay runs sha256, append and prepend only. Any other operation fails the
  whole proof closed, since its argument and result cannot be followed.
- A fork, tag 0xff, splits the tree; every branch is read.
- A Bitcoin block header attestation names a height. Its message must equal
  the merkle root of the header at that height, and the header must hash to
  the block hash Esplora gave for the height. Any other attestation, such as
  a pending calendar one, attests nothing.

A proof holds when at least one Bitcoin attestation holds, and it dates the
event to the lowest such height. That is an order proven on chain, not proof
of publication: anyone may stamp any event id.

loudpi-fuzz stamps nothing and holds no calendar. Everything here is pure: the
caller reads the headers, this module decides.
"""

import base64
import binascii
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass

from .model.values import FuzzError

MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
VERSION = 1

SHA256 = 0x08
APPEND = 0xF0
PREPEND = 0xF1
OPS = {SHA256: "sha256", APPEND: "append", PREPEND: "prepend"}
ATTESTATION = 0x00
FORK = 0xFF
BITCOIN = bytes.fromhex("0588960d73d71901")
PENDING = bytes.fromhex("83dfe30d2ef90c8e")

# The limits of python-opentimestamps.
MAX_ARGUMENT = 4096
MAX_MESSAGE = 4096
MAX_PAYLOAD = 8192
# A proof of an event id stays small; this bounds the publication one event can cause.
MAX_PROOF = 64 * 1024
MAX_DEPTH = 256
MAX_ATTESTATIONS = 32


class ProofError(FuzzError, ValueError):
    """Bytes that are not an .ots proof this module can follow."""


@dataclass(frozen=True)
class Attestation:
    """One attestation and the message the operations led to.

    height is the block height of a Bitcoin attestation, else None.
    """

    tag: bytes
    message: bytes
    height: int | None

    @property
    def bitcoin(self) -> bool:
        return self.tag == BITCOIN


@dataclass(frozen=True)
class Proof:
    """A parsed .ots file: the sha256 digest it stamps and every attestation reached."""

    digest: bytes
    attestations: tuple[Attestation, ...]

    @property
    def heights(self) -> tuple[int, ...]:
        """The heights the Bitcoin attestations claim, lowest first, deduped."""
        return tuple(sorted({a.height for a in self.attestations if a.height is not None}))


@dataclass(frozen=True)
class Stamp:
    """What a checked proof shows: the lowest block whose header holds it."""

    event_id: str
    height: int
    block_hash: str


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.at = 0

    def take(self, size: int) -> bytes:
        if self.at + size > len(self.data):
            raise ProofError("the proof ends early")
        chunk = self.data[self.at : self.at + size]
        self.at += size
        return chunk

    def byte(self) -> int:
        return self.take(1)[0]

    def varuint(self) -> int:
        value = shift = 0
        while True:
            byte = self.byte()
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7
            if shift > 63:
                raise ProofError("a varuint runs past 64 bits")

    def varbytes(self, limit: int) -> bytes:
        size = self.varuint()
        if size > limit:
            raise ProofError(f"a field of {size} bytes passes the {limit} byte limit")
        return self.take(size)


def apply(op: int, message: bytes, argument: bytes) -> bytes:
    """One operation of the replay."""
    if op == SHA256:
        result = hashlib.sha256(message).digest()
    elif op == APPEND:
        result = message + argument
    elif op == PREPEND:
        result = argument + message
    else:
        raise ProofError(f"operation {op:#04x} is not replayed")
    if len(result) > MAX_MESSAGE:
        raise ProofError(f"an operation result passes {MAX_MESSAGE} bytes")
    return result


def attestation(reader: Reader, message: bytes) -> Attestation:
    tag = reader.take(len(BITCOIN))
    payload = reader.varbytes(MAX_PAYLOAD)
    if tag != BITCOIN:
        return Attestation(tag, message, None)
    inner = Reader(payload)
    height = inner.varuint()
    if inner.at != len(payload):
        raise ProofError("a Bitcoin attestation carries bytes after its height")
    return Attestation(tag, message, height)


def branch(reader: Reader, message: bytes, found: list[Attestation], depth: int) -> None:
    """Read one timestamp: its forks, then its last tag, recursing through operations."""
    if depth > MAX_DEPTH:
        raise ProofError(f"the proof nests deeper than {MAX_DEPTH}")
    tag = reader.byte()
    while tag == FORK:
        step(reader, reader.byte(), message, found, depth)
        tag = reader.byte()
    step(reader, tag, message, found, depth)


def step(reader: Reader, tag: int, message: bytes, found: list[Attestation], depth: int) -> None:
    if tag == ATTESTATION:
        found.append(attestation(reader, message))
        if len(found) > MAX_ATTESTATIONS:
            raise ProofError(f"the proof holds more than {MAX_ATTESTATIONS} attestations")
        return
    if tag not in OPS:
        raise ProofError(f"operation {tag:#04x} is not replayed")
    argument = b"" if tag == SHA256 else reader.varbytes(MAX_ARGUMENT)
    branch(reader, apply(tag, message, argument), found, depth + 1)


def parse(data: bytes) -> Proof:
    """Every attestation of an .ots file, with the message replayed to it. Raises ProofError."""
    if len(data) > MAX_PROOF:
        raise ProofError(f"the proof is over {MAX_PROOF} bytes")
    reader = Reader(data)
    if reader.take(len(MAGIC)) != MAGIC:
        raise ProofError("not an .ots file")
    if reader.varuint() != VERSION:
        raise ProofError("not an .ots file of version 1")
    if reader.byte() != SHA256:
        raise ProofError("the file digest is not sha256")
    digest = reader.take(32)
    found: list[Attestation] = []
    branch(reader, digest, found, 0)
    if reader.at != len(data):
        raise ProofError("bytes follow the proof")
    return Proof(digest, tuple(found))


def decode(content: str) -> bytes:
    """The .ots bytes of a kind 1040 content, base64. Raises ProofError."""
    try:
        return base64.b64decode(content.strip(), validate=True)
    except binascii.Error, ValueError:
        raise ProofError("the content is not base64") from None


def read(content: str, event_id: str) -> Proof:
    """The proof a kind 1040 content carries, its digest checked against event_id."""
    proof = parse(decode(content))
    if proof.digest.hex() != event_id:
        raise ProofError("the proof stamps another digest than the event id")
    if not proof.heights:
        raise ProofError("the proof holds no Bitcoin attestation")
    return proof


def merkle_root(header: bytes) -> bytes:
    """The merkle root of an 80 byte block header, in the byte order it is hashed in."""
    return header[36:68]


def block_hash(header: bytes) -> str:
    """The block hash of a header, as Esplora prints it."""
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()


def holds(item: Attestation, block: str, header_hex: str) -> bool:
    """True when the header hashes to block and its merkle root is the message."""
    try:
        header = bytes.fromhex(header_hex)
    except ValueError:
        return False
    if len(header) != 80 or block_hash(header) != block:
        return False
    return item.message == merkle_root(header)


def check(
    proof: Proof, event_id: str, headers: Mapping[int, tuple[str, str]]
) -> tuple[Stamp | None, str | None]:
    """The stamp of event_id, or why none holds.

    headers maps a height to (block hash, header hex) as Esplora answered.
    A height missing from headers was not read and holds nothing.
    """
    if proof.digest.hex() != event_id:
        return None, "the proof stamps another digest than the event id"
    attested = sorted(
        (a for a in proof.attestations if a.bitcoin), key=lambda a: (a.height or 0, a.message)
    )
    if not attested:
        return None, "the proof holds no Bitcoin attestation"
    unread = False
    for item in attested:
        # A Bitcoin attestation always names its height.
        height = item.height
        if height is None or height not in headers:
            unread = True
            continue
        block, header = headers[height]
        if holds(item, block, header):
            return Stamp(event_id, height, block), None
    if unread:
        return None, "the block header of the attested height was not read"
    return None, "no attested block header holds the proof"
