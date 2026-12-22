"""Unsigned BIP-174 PSBTs from public UTXOs, for wallets that sign and broadcast.

loudpi-fuzz builds the unsigned transaction and hands it over as a version 0
PSBT. The patron's wallet signs it and broadcasts it; loudpi-fuzz never sees
a signature, a private key or an xpub here.

A Spender is a paying address, as its script, the public key its wallet gave
and, when known, that key's KeyOrigin; it checks itself when made. A Coin is one
confirmed UTXO of a Spender.
plan() is Fuzz's own selector: it takes the patron's key, the
payment lines as (BitcoinAddress, sats), the coins of one or more paying
addresses and the change spender, selects coins largest first across every
paying address, adds change back to the change spender when the change
clears its dust limit, gives any smaller change to the fee, and shuffles the
outputs, as Core and BDK do, unless asked to leave them in order. The fee
rate is whole sat/vB, at most the cap the caller passes. psbt() then takes
the raw bytes of each previous transaction a segwit v0 coin needs
(TransactionPlan.needs) and writes the PSBT. A script carries no network:
the caller reads each string on its own network with
loudpi.fuzz.model.values.bitcoin_address() (Definitions And Test Vectors,
Bitcoin address). fuzz.drafts offers both, as drafts.plan and drafts.psbt.

The one data output is the Fuzz output, of 0 sats, written from the patron's
key, which plan() refuses when it names no point. Every payment is a Bitcoin
address, and no Bitcoin address is a script starting with 6a, so every plan
carries exactly one such output. That is the library's own default, not a
rule of Fuzz, which no longer asks it: Fuzz asks only for one
Fuzz output naming the key.

Inputs may be P2WPKH, P2TR key path or P2SH-P2WPKH. Each segwit v0 input
carries its whole previous transaction (non-witness UTXO) and its witness
UTXO. A P2SH-P2WPKH input needs the wallet's public key for its redeem
script; a P2TR input carries the internal key when the wallet gives it.
An input whose Spender has a KeyOrigin names it, with its public key, in
PSBT_IN_BIP32_DERIVATION or PSBT_IN_TAP_BIP32_DERIVATION: a signer that finds
its key by path reads it there. key_origin() reads the text a wallet gives.
The path is not checked against the key; outputs name none.
The Spender checks each key against the address: hash160 for v0, the
BIP-341 tweak for taproot. Every input type here is segwit, so the txid is
fixed before the wallet signs: Plan.txid gives it, so a client can name the
transaction before it is broadcast.

Everything here is pure: no I/O, no web layer, no wallet method. It raises
the model's one error, RefusedError.
"""

import re
import secrets
import struct
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from . import _fuzz as fuzz
from . import bip340
from .bitcoin import Unspent
from .model.values import BitcoinAddress, Key, RefusedError, Sats, Txid, script_type
from .wire import Output, RawInput, RawTransaction, Reader, hash160, read, varint

MAGIC = b"psbt\xff"
# Added to a child number derived hardened (BIP-32).
HARDENED = 0x80000000
# BIP-32 counts a key's depth in one byte.
MAX_DEPTH = 255
VERSION = 2
# Opt in to replacement, so a spender can bump a stuck payment.
SEQUENCE = 0xFFFFFFFD

GLOBAL_UNSIGNED_TX = 0x00
IN_NON_WITNESS_UTXO = 0x00
IN_WITNESS_UTXO = 0x01
IN_REDEEM_SCRIPT = 0x04
IN_BIP32_DERIVATION = 0x06
IN_TAP_BIP32_DERIVATION = 0x16
IN_TAP_INTERNAL_KEY = 0x17

# The input types a Spender pays from.
type InputType = Literal["p2wpkh", "p2tr", "p2sh-p2wpkh"]
P2WPKH: InputType = "p2wpkh"
P2TR: InputType = "p2tr"
P2SH_P2WPKH: InputType = "p2sh-p2wpkh"
INPUT_TYPES: tuple[InputType, ...] = (P2WPKH, P2TR, P2SH_P2WPKH)

# Weight units of one input of each type: 41 bytes outside the witness, the
# P2SH push of the redeem script, and the witness a wallet adds. A
# taproot signature is 64 bytes, or 65 with an explicit sighash byte; the
# estimate takes 65, so the rate is never under the one asked.
INPUT_WEIGHT = {
    P2WPKH: 41 * 4 + 108,
    P2SH_P2WPKH: 64 * 4 + 108,
    P2TR: 41 * 4 + 67,
}
# Dust limits of change by output type.
DUST = {"p2wpkh": 294, "p2tr": 330, "p2wsh": 330, "p2sh": 540, "p2pkh": 546}
MAX_INPUTS = 100
MAX_OUTPUTS = 64
MAX_SATS = 21_000_000 * 100_000_000


def grouped(sats: int) -> str:
    """Whole sats as a client prints them, with a thousands comma: 21,000."""
    return f"{sats:,}"


class InsufficientFundsError(RefusedError):
    """The coins fall short of the payment and its fee."""

    def __init__(self, needed: int, held: int, addresses: int = 1) -> None:
        named = "the address" if addresses == 1 else f"the {addresses} paying addresses"
        super().__init__(
            f"the confirmed coins of {named} hold {grouped(held)} sats,"
            f" and the payment needs {grouped(needed)} sats with its fee"
        )
        self.needed = needed
        self.held = held


def dust_of(address: BitcoinAddress) -> int:
    """The dust limit of an output paying address, by its script type."""
    kind = script_type(address)
    return DUST.get(kind, 546) if kind is not None else 546


def output_weight(script: bytes) -> int:
    return 4 * (8 + len(varint(len(script))) + len(script))


def weight(input_types: Sequence[InputType], scripts: Sequence[bytes]) -> int:
    """The weight of a signed transaction with these inputs and output scripts."""
    found = 4 * (4 + 4 + len(varint(len(input_types))) + len(varint(len(scripts))))
    found += 2  # segwit marker and flag
    found += sum(INPUT_WEIGHT[kind] for kind in input_types)
    return found + sum(output_weight(script) for script in scripts)


def vsize(input_types: Sequence[InputType], scripts: Sequence[bytes]) -> int:
    return -(-weight(input_types, scripts) // 4)


def compressed_point(key: bytes) -> tuple[int, int] | None:
    """The point of a 33 byte compressed key, or None."""
    if len(key) != 33 or key[0] not in (2, 3):
        return None
    point = bip340.lift_x(int.from_bytes(key[1:], "big"))
    if point is None:
        return None
    if (point[1] & 1) != (key[0] & 1):
        point = (point[0], bip340.p - point[1])
    return point


def taproot_output_key(internal: bytes) -> bytes | None:
    """The BIP-341 output key of an x-only internal key with no script tree, or None."""
    point = bip340.lift_x(int.from_bytes(internal, "big")) if len(internal) == 32 else None
    if point is None:
        return None
    tweak = int.from_bytes(bip340.tagged_hash("TapTweak", internal), "big")
    if tweak >= bip340.n:
        return None
    tweaked = bip340.point_add(point, bip340.point_mul(bip340.G, tweak))
    return None if tweaked is None else bip340.bytes_from_int(bip340.x(tweaked))


@dataclass(frozen=True)
class KeyOrigin:
    """Where a wallet derives a public key (BIP-174): the fingerprint of its
    master key, 4 bytes, and the child numbers from the master key, HARDENED
    added to a hardened one. RefusedError otherwise."""

    fingerprint: bytes
    path: tuple[int, ...]

    def __post_init__(self) -> None:
        if len(self.fingerprint) != 4:
            raise RefusedError("a master key fingerprint is 4 bytes")
        if len(self.path) > MAX_DEPTH or not all(0 <= n < 2 * HARDENED for n in self.path):
            raise RefusedError("a key path is at most 255 child numbers of 32 bits")

    @property
    def value(self) -> bytes:
        """The bytes a PSBT holds: the fingerprint, then each number."""
        return self.fingerprint + b"".join(n.to_bytes(4, "little") for n in self.path)


def key_origin(fingerprint: str, path: str) -> KeyOrigin:
    """The KeyOrigin a wallet writes as text: 8 hex digits, and a path such as
    m/84'/0'/0'/0/0, where ' or h marks a hardened number. RefusedError for any
    other text."""
    if not re.fullmatch(r"[0-9a-fA-F]{8}", fingerprint):
        raise RefusedError("a master key fingerprint is 8 hex digits")
    root, *parts = path.split("/")
    if root != "m" or len(parts) > MAX_DEPTH:
        raise RefusedError("a key path starts with m and has at most 255 numbers")
    numbers = []
    for part in parts:
        found = re.fullmatch(r"([0-9]{1,10})(['h]?)", part)
        if found is None or int(found[1]) >= HARDENED:
            raise RefusedError("a key path is numbers under 2147483648, each with ' or h or none")
        numbers.append(int(found[1]) + (HARDENED if found[2] else 0))
    return KeyOrigin(bytes.fromhex(fingerprint), tuple(numbers))


@dataclass(frozen=True)
class Spender:
    """A paying address, as its script, and the public key its wallet gave:
    33 bytes compressed, or 32 x-only for taproot, else empty. It checks
    itself when made, and is RefusedError unless the address is P2WPKH, P2TR or
    P2SH and the key fits it: P2SH-P2WPKH needs the compressed key whose
    redeem script the address hashes, and P2WPKH and P2TR check a key when
    given, by hash160 or the BIP-341 tweak."""

    address: BitcoinAddress
    public_key: bytes = b""
    origin: KeyOrigin | None = None

    def __post_init__(self) -> None:
        kind, script, key = self.input_type, self.address, self.public_key
        if self.origin is not None and not key:
            raise RefusedError("a key path needs the public key derived at it")
        if kind == P2WPKH and key:
            if compressed_point(key) is None or hash160(key) != script[2:]:
                raise RefusedError("the public key is not the key of this P2WPKH address")
        if kind == P2TR and key and taproot_output_key(self.internal) != script[2:]:
            raise RefusedError("the public key is not the internal key of this taproot address")
        if kind == P2SH_P2WPKH:
            if compressed_point(key) is None:
                raise RefusedError(
                    "a P2SH address pays only with the wallet's compressed public key"
                )
            if hash160(self.redeem) != script[2:22]:
                raise RefusedError(
                    "the public key does not make the P2SH-P2WPKH script of this address"
                )

    @property
    def input_type(self) -> InputType:
        """The input type, read from the script, or RefusedError."""
        kind = script_type(self.address)
        if kind == "p2wpkh":
            return P2WPKH
        if kind == "p2tr":
            return P2TR
        if kind == "p2sh":
            return P2SH_P2WPKH
        raise RefusedError(
            f"this client builds PSBTs for P2WPKH, P2TR and P2SH-P2WPKH coins, not {kind}"
        )

    @property
    def script(self) -> bytes:
        return bytes(self.address)

    @property
    def redeem(self) -> bytes:
        """The redeem script of P2SH-P2WPKH, else empty."""
        if script_type(self.address) != "p2sh":
            return b""
        return b"\x00\x14" + hash160(self.public_key)

    @property
    def internal(self) -> bytes:
        """The x-only internal key of P2TR when the wallet gave it, else empty."""
        key = self.public_key
        if script_type(self.address) != "p2tr" or not key:
            return b""
        return key[1:] if len(key) == 33 and compressed_point(key) else key


# Coins and outputs.


@dataclass(frozen=True)
class Coin:
    """One confirmed UTXO of a paying address and the Spender it belongs to."""

    txid: Txid
    vout: int
    sats: Sats
    spender: Spender


def coins(utxos: Iterable[Unspent], spender: Spender) -> list[Coin]:
    """The confirmed UTXOs of spender's address, largest first.

    A mempool UTXO is left out. A value over MAX_SATS is refused: a taproot
    coin has no previous transaction to check it, and the PSBT writes each
    value in eight bytes. psbt() checks each segwit v0 coin against its
    previous transaction.
    """
    found = []
    for utxo in utxos:
        if not utxo.confirmed:
            continue
        txid, vout, sats = utxo.txid, utxo.vout, utxo.sats
        if not 0 <= sats <= MAX_SATS:
            raise RefusedError(f"the chain server sent {sats} sats for output {vout} of {txid}")
        found.append(Coin(Txid(txid), vout, Sats(sats), spender))
    return ordered(found)


def ordered(held: Iterable[Coin]) -> list[Coin]:
    """Coins largest first, so the coins of several paying addresses mix as one pool."""
    return sorted(held, key=lambda coin: (-coin.sats, coin.txid, coin.vout))


def previous_of(coin: Coin, raw: bytes | None) -> RawTransaction:
    """The previous transaction of coin, read from raw and checked: its txid,
    and its output at coin.vout paying the coin's address its sats. RefusedError
    when raw is missing or does not hold."""
    if raw is None:
        raise RefusedError(f"the transaction {coin.txid} of a coin was not read")
    held = read(raw)
    if held.txid != coin.txid:
        raise RefusedError(f"the transaction read for {coin.txid} has another txid")
    if coin.vout >= len(held.outputs):
        raise RefusedError(f"the transaction {coin.txid} has no output {coin.vout}")
    if held.outputs[coin.vout] != Output(coin.spender.script, coin.sats):
        raise RefusedError(f"output {coin.vout} of {coin.txid} does not pay the address its value")
    return held


# How plan() orders its outputs: shuffled, as Bitcoin Core and BDK do, so
# the change does not show by its position, or untouched:
# the payments in order, the Fuzz output, then the change.
type Ordering = Literal["shuffle", "untouched"]


@dataclass(frozen=True)
class TransactionPlan:
    """An unsigned payment: the coins it spends, its outputs, and its fee.

    spender is the change spender. change is the sats paid back to it, 0
    when the change went to the fee; outputs then hold no change output."""

    inputs: tuple[Coin, ...]
    outputs: tuple[Output, ...]
    spender: Spender
    change: Sats
    fee: Sats
    vsize: int
    fee_rate: int

    @property
    def paid(self) -> int:
        """The sats the payment lines pay, change left out."""
        return sum(output.sats for output in self.outputs) - self.change

    @property
    def spenders(self) -> tuple[Spender, ...]:
        """Each paying address whose coins this plan spends, in input order, once."""
        found = {coin.spender.address: coin.spender for coin in self.inputs}
        return tuple(found.values())

    @property
    def signing(self) -> dict[BitcoinAddress, list[int]]:
        """Each paying address and the indexes of its inputs, as signPsbt takes
        them once each address is named by its string."""
        found: dict[BitcoinAddress, list[int]] = {}
        for index, coin in enumerate(self.inputs):
            found.setdefault(coin.spender.address, []).append(index)
        return found

    @property
    def needs(self) -> frozenset[Txid]:
        """The txids whose raw transaction psbt() needs: those of the segwit v0
        coins spent."""
        return frozenset(c.txid for c in self.inputs if c.spender.input_type != P2TR)

    def unsigned(self) -> RawTransaction:
        """The transaction before any input is signed."""
        inputs = tuple(RawInput(coin.txid, coin.vout, b"", SEQUENCE) for coin in self.inputs)
        return RawTransaction(VERSION, inputs, self.outputs, 0)

    @property
    def txid(self) -> Txid:
        """The txid the signed transaction will have. Every input is segwit, so a
        signature changes only the witness; a P2SH-P2WPKH input's scriptSig is
        the push of its redeem script, which loudpi-fuzz already holds."""
        tx = self.unsigned()
        inputs = []
        for item, coin in zip(tx.inputs, self.inputs, strict=True):
            redeem = coin.spender.redeem
            script = bytes([len(redeem)]) + redeem if redeem else b""
            inputs.append(RawInput(item.txid, item.vout, script, item.sequence))
        return RawTransaction(tx.version, tuple(inputs), tx.outputs, tx.locktime).txid


def payment_outputs(lines: Iterable[tuple[BitcoinAddress, int]]) -> list[Output]:
    """The payment outputs, each a Bitcoin address paid over its dust limit, or RefusedError."""
    found = []
    for address, sats in lines:
        # The address first, so a 6a script of 0 sats is refused as no address.
        if script_type(address) is None:
            raise RefusedError("a payment script is not an address")
        if type(sats) is not int or not 0 < sats <= MAX_SATS:
            raise RefusedError(f"{sats!r} is not a sat amount")
        if sats < dust_of(address):
            raise RefusedError(f"{grouped(sats)} sats to an address is under its dust limit")
        found.append(Output(bytes(address), Sats(sats)))
    if not found:
        raise RefusedError("a transaction pays at least one Bitcoin address")
    return found


def fuzz_output(script: bytes) -> Output:
    """The output of script, or RefusedError unless script is a Fuzz output that
    the decoder reads as a key."""
    if fuzz.decode(script.hex()) is None:
        raise RefusedError("the data script is not a Fuzz output naming a key")
    return Output(script, Sats(0))


def select(
    held: Sequence[Coin], spender: Spender, outputs: Sequence[Output], fee_rate: int
) -> tuple[list[Coin], int, int]:
    """Coins largest first until they pay outputs and the fee.

    held may mix the coins of several paying addresses; each coin's own type
    sets its weight. spender is the change spender. Returns the coins, the change
    and the fee. Change under the change spender's dust limit goes to the fee,
    so the change is then 0.
    """
    target = sum(output.sats for output in outputs)
    scripts = [output.script for output in outputs]
    dust = dust_of(spender.address)
    chosen: list[Coin] = []
    total = 0
    for coin in held[:MAX_INPUTS]:
        chosen.append(coin)
        total += coin.sats
        kinds = [item.spender.input_type for item in chosen]
        with_change = fee_rate * vsize(kinds, [*scripts, spender.script])
        change = total - target - with_change
        if change >= dust:
            return chosen, change, with_change
        without = fee_rate * vsize(kinds, scripts)
        if total - target >= without:
            return chosen, 0, total - target
    kinds = [item.spender.input_type for item in chosen] or [spender.input_type]
    addresses = len({coin.spender.address for coin in held} | {spender.address})
    raise InsufficientFundsError(target + fee_rate * vsize(kinds, scripts), total, addresses)


def key_value(key: bytes, value: bytes) -> bytes:
    return varint(len(key)) + key + varint(len(value)) + value


def derivation(spender: Spender, origin: KeyOrigin) -> bytes:
    """The input field naming origin with the spender's key. A taproot key
    path spend has no script leaf, so its field counts none."""
    if spender.input_type == P2TR:
        key = bytes([IN_TAP_BIP32_DERIVATION]) + spender.internal
        return key_value(key, varint(0) + origin.value)
    return key_value(bytes([IN_BIP32_DERIVATION]) + spender.public_key, origin.value)


def encode(
    tx: RawTransaction, chosen: Sequence[Coin], previous: Mapping[Txid, RawTransaction]
) -> bytes:
    """The version 0 PSBT of an unsigned transaction spending chosen coins,
    each input carrying what its own spender's type needs."""
    found = MAGIC + key_value(bytes([GLOBAL_UNSIGNED_TX]), tx.raw) + b"\x00"
    for coin in chosen:
        spender = coin.spender
        if spender.input_type != P2TR:
            found += key_value(bytes([IN_NON_WITNESS_UTXO]), previous[coin.txid].raw)
        utxo = struct.pack("<q", coin.sats) + varint(len(spender.script)) + spender.script
        found += key_value(bytes([IN_WITNESS_UTXO]), utxo)
        if spender.redeem:
            found += key_value(bytes([IN_REDEEM_SCRIPT]), spender.redeem)
        if spender.origin is not None:
            found += derivation(spender, spender.origin)
        if spender.internal:
            found += key_value(bytes([IN_TAP_INTERNAL_KEY]), spender.internal)
        found += b"\x00"
    return found + b"\x00" * len(tx.outputs)


def plan(
    patron: Key,
    pay: Iterable[tuple[BitcoinAddress, int]],
    held: Sequence[Coin],
    change: Spender,
    fee_rate: int,
    max_fee_rate: int,
    ordering: Ordering = "shuffle",
) -> TransactionPlan:
    """The plan paying each (address, sats) line and naming patron in one
    Fuzz output, from held coins, largest first, at fee_rate sat/vB.

    change is the change spender; held may hold the coins of several paying
    addresses, each naming its own. A plan reads no previous transaction;
    psbt() takes those it needs. RefusedError, for a patron key that names no
    point and a rate over max_fee_rate among others, and
    InsufficientFundsError when the coins fall short.
    """
    if type(fee_rate) is not int or fee_rate < 1:
        raise RefusedError("the fee rate is whole sat/vB, at least 1")
    if fee_rate > max_fee_rate:
        raise RefusedError(f"the fee rate is over this client's cap of {max_fee_rate} sat/vB")
    try:
        script = bytes.fromhex(fuzz.encode(patron))
    except ValueError as error:
        raise RefusedError(f"the patron key: {error}") from None
    outputs = payment_outputs(pay)
    outputs.append(fuzz_output(script))
    if len(outputs) > MAX_OUTPUTS:
        raise RefusedError(f"a PSBT here holds at most {MAX_OUTPUTS} outputs")
    chosen, back, fee = select(ordered(held), change, outputs, fee_rate)
    if back:
        outputs.append(Output(change.script, Sats(back)))
    if ordering == "shuffle":
        secrets.SystemRandom().shuffle(outputs)
    size = vsize([coin.spender.input_type for coin in chosen], [o.script for o in outputs])
    return TransactionPlan(
        tuple(chosen), tuple(outputs), change, Sats(back), Sats(fee), size, fee_rate
    )


def psbt(planned: TransactionPlan, previous: Mapping[Txid, bytes]) -> bytes:
    """The version 0 PSBT of a plan, each segwit v0 input carrying its previous
    transaction, read from previous by txid and checked against the coin:
    RefusedError when one in planned.needs is missing or does not hold."""
    read_back = {
        coin.txid: previous_of(coin, previous.get(coin.txid))
        for coin in planned.inputs
        if coin.spender.input_type != P2TR
    }
    return encode(planned.unsigned(), planned.inputs, read_back)


# Reading a PSBT back, to test it or show what it pays.


@dataclass(frozen=True)
class Decoded:
    tx: RawTransaction
    inputs: tuple[dict[int, bytes], ...]
    outputs: tuple[dict[int, bytes], ...]


def decode(data: bytes) -> Decoded:
    """The unsigned transaction and the one-byte-key fields of each map, or RefusedError."""
    reader = Reader(data)
    if reader.take(5) != MAGIC:
        raise RefusedError("not a PSBT: the magic bytes are missing")

    def read_map() -> dict[int, bytes]:
        held: dict[int, bytes] = {}
        while True:
            size = reader.varint()
            if size == 0:
                return held
            key = reader.take(size)
            value = reader.take(reader.varint())
            if len(key) == 1:
                held[key[0]] = value

    globals_ = read_map()
    if GLOBAL_UNSIGNED_TX not in globals_:
        raise RefusedError("not a PSBT: no unsigned transaction")
    tx = read(globals_[GLOBAL_UNSIGNED_TX])
    inputs = tuple(read_map() for _ in tx.inputs)
    outputs = tuple(read_map() for _ in tx.outputs)
    if not reader.done():
        raise RefusedError("not a PSBT: bytes follow the last map")
    return Decoded(tx, inputs, outputs)
