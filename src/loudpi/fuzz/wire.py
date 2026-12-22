"""A Bitcoin transaction in bytes: the hashes, the compact size and the
reader its encoding needs, the Output, and the transaction as its bytes lay it
out (RawTransaction), read() from bytes with or without witness and .raw back.

Output is the one type of an output in the library: the script it pays and
its sats; loudpi.fuzz.model.chain names it beside the Transaction, which holds
what Fuzz reads of a transaction. A RawTransaction is the layout the PSBT
writer and the BIP-322 checker work in: version, inputs by outpoint, outputs
and locktime, no witness. RIPEMD-160 is pure Python here, since OpenSSL
builds may leave it out. Pure: no I/O.
"""

import hashlib
import struct
from dataclasses import dataclass

from .model.values import RefusedError, Sats, Txid, sats, txid


@dataclass(frozen=True)
class Output:
    """An output: the script it pays and its sats. A script that is a
    Bitcoin address compares equal to that BitcoinAddress."""

    script: bytes
    sats: Sats


def ripemd160(data: bytes) -> bytes:
    """RIPEMD-160 of data, in pure Python."""
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    message = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64)
    message += struct.pack("<Q", (8 * len(data)) & 0xFFFFFFFFFFFFFFFF)
    for start in range(0, len(message), 64):
        block = struct.unpack("<16I", message[start : start + 64])
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            round_ = j // 16
            fl = _f(round_, bl, cl, dl)
            t = _rotl((al + fl + block[_RL[j]] + _KL[round_]) & 0xFFFFFFFF, _SL[j]) + el
            al, el, dl, cl, bl = el, dl, _rotl(cl, 10), bl, t & 0xFFFFFFFF
            fr = _f(4 - round_, br, cr, dr)
            t = _rotl((ar + fr + block[_RR[j]] + _KR[round_]) & 0xFFFFFFFF, _SR[j]) + er
            ar, er, dr, cr, br = er, dr, _rotl(cr, 10), br, t & 0xFFFFFFFF
        left, right = (al, bl, cl, dl, el), (ar, br, cr, dr, er)
        h = [
            (h[1] + left[2] + right[3]) & 0xFFFFFFFF,
            (h[2] + left[3] + right[4]) & 0xFFFFFFFF,
            (h[3] + left[4] + right[0]) & 0xFFFFFFFF,
            (h[4] + left[0] + right[1]) & 0xFFFFFFFF,
            (h[0] + left[1] + right[2]) & 0xFFFFFFFF,
        ]
    return struct.pack("<5I", *h)


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _f(round_: int, x: int, y: int, z: int) -> int:
    if round_ == 0:
        return x ^ y ^ z
    if round_ == 1:
        return (x & y) | (~x & z)
    if round_ == 2:
        return (x | (~y & 0xFFFFFFFF)) ^ z
    if round_ == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | (~z & 0xFFFFFFFF))


# Message word order and rotations of RIPEMD-160, left and right lines.
_RL = [
    *range(16),
    *(7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8),
    *(3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12),
    *(1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2),
    *(4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13),
]
_RR = [
    *(5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12),
    *(6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2),
    *(15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13),
    *(8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14),
    *(12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11),
]
_SL = [
    *(11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    *(7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
    *(11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
    *(11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
    *(9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6),
]
_SR = [
    *(8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
    *(9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
    *(9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
    *(15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
    *(8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11),
]
_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


class Reader:
    """Bytes read front to back. Running past the end raises RefusedError,
    and so does a compact size not in its shortest form, as in Bitcoin Core."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise RefusedError("the bytes end early")
        chunk = self.data[self.at : self.at + size]
        self.at += size
        return chunk

    def varint(self) -> int:
        first = self.take(1)[0]
        size = {0xFD: 2, 0xFE: 4, 0xFF: 8}.get(first, 0)
        if not size:
            return first
        found = int.from_bytes(self.take(size), "little")
        if len(varint(found)) != 1 + size:
            raise RefusedError("a compact size is longer than it need be")
        return found

    def done(self) -> bool:
        return self.at == len(self.data)


@dataclass(frozen=True)
class RawInput:
    """An input as its bytes hold it: the outpoint it spends, its scriptSig
    and its sequence."""

    txid: Txid
    vout: int
    script_sig: bytes
    sequence: int


@dataclass(frozen=True)
class RawTransaction:
    """A transaction as its bytes lay it out, with no witness. txid is the
    hash of that serialization."""

    version: int
    inputs: tuple[RawInput, ...]
    outputs: tuple[Output, ...]
    locktime: int

    @property
    def raw(self) -> bytes:
        """The serialization without witness."""
        found = struct.pack("<i", self.version) + varint(len(self.inputs))
        for item in self.inputs:
            found += bytes.fromhex(item.txid)[::-1] + struct.pack("<I", item.vout)
            found += varint(len(item.script_sig)) + item.script_sig
            found += struct.pack("<I", item.sequence)
        found += varint(len(self.outputs))
        for output in self.outputs:
            found += struct.pack("<q", output.sats) + varint(len(output.script)) + output.script
        return found + struct.pack("<I", self.locktime)

    @property
    def txid(self) -> Txid:
        return Txid(sha256d(self.raw)[::-1].hex())


def read(data: bytes) -> RawTransaction:
    """A transaction from its raw bytes, with or without witness, or RefusedError."""
    reader = Reader(data)
    version = struct.unpack("<i", reader.take(4))[0]
    count = reader.varint()
    witness = False
    if count == 0:
        if reader.take(1) != b"\x01":
            raise RefusedError("not a transaction: a zero input count without the witness flag")
        witness = True
        count = reader.varint()
    inputs = []
    for _ in range(count):
        spent = txid(reader.take(32)[::-1].hex())
        vout = struct.unpack("<I", reader.take(4))[0]
        script = reader.take(reader.varint())
        sequence = struct.unpack("<I", reader.take(4))[0]
        inputs.append(RawInput(spent, vout, script, sequence))
    outputs = []
    for _ in range(reader.varint()):
        value = struct.unpack("<q", reader.take(8))[0]
        if value < 0:
            raise RefusedError("not a transaction: an output of fewer than 0 sats")
        outputs.append(Output(reader.take(reader.varint()), sats(value)))
    if witness:
        for _ in inputs:
            for _ in range(reader.varint()):
                reader.take(reader.varint())
    locktime = struct.unpack("<I", reader.take(4))[0]
    if not reader.done():
        raise RefusedError("not a transaction: bytes follow the locktime")
    return RawTransaction(version, tuple(inputs), tuple(outputs), locktime)
