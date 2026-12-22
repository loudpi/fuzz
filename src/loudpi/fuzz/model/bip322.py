"""What "the Bitcoin address signs" means: a BIP-322 message signature that holds.

The Fuzz text counts a BIP-322 signature in three forms: simple (prefix
`smp`, or no prefix when the Bitcoin address is not P2PKH) and full (`ful`),
each with a result valid at time 0 and age 0, so its to_sign has lock time 0
and sequence 0, and version 0 (a full signature may also have version 2, as
BIP-322 allows); or, only for a P2PKH Bitcoin address, Legacy (no prefix,
header 27 to 34). Proof of funds (`pof`) never counts.

signs_bitcoin() verifies a signature against the Bitcoin address's script
for the spends this model knows how to check:

- P2TR, key path, no annex, sighash default or ALL (BIP-341)
- P2WPKH, a compressed key, a low s, sighash ALL (BIP-143)
- P2PKH, in the Legacy form, and in the full form: a scriptSig of two
  pushes, a low s, sighash ALL, then the key whose hash160 is the script's
- P2SH, in the full form: its redeem script run by model.script with the
  legacy signature message, or a P2WPKH or P2WSH program nested in it
- P2WSH: its witness script run by model.script with BIP-143's message
- a witness program of version 1 and another length than 32 bytes (P2A
  among them): anyone can spend it (BIP-341), and BIP-322 forbids only
  witness versions above 1, so any witness signs for it

The scripts run under consensus and the rules BIP-322 names.
A P2TR script path, another sighash type, or an opcode
model.script does not check is not checked here, and its signature does
not count. A
BIP-137 signature, the old form with a segwit header of 35 to 42, is no
BIP-322 form, and never counts. Every Bitcoin address a Fuzz client asks a
wallet to sign for, bc1q and bc1p, is checked.
"""

import base64
import hashlib
import threading
from enum import Enum

from .. import bip340, wire
from . import ecdsa
from .curve import Curve
from .script import clean as script_clean
from .script import pushes as script_pushes
from .script import run as script_run
from .values import BitcoinAddress, RefusedError

MESSAGE_TAG = "BIP0322-signed-message"
OP_RETURN = b"\x6a"
# to_sign's one output: 0 sats to a script of OP_RETURN alone.
TO_SIGN_OUTPUT = bytes(8) + b"\x01" + OP_RETURN
# The segwit marker and flag (BIP-144). A full to_sign that spends no
# witness program, such as a P2PKH one, is serialized without them.
SEGWIT_MARKER = b"\x00\x01"
# The versions BIP-322's upgradeable rules allow to_sign in the full form;
# any other gives inconclusive, which does not count. The simple form's
# to_sign has version 0.
FULL_VERSIONS = (bytes(4), (2).to_bytes(4, "little"))
# Legacy's headers: 27 to 30 for an uncompressed key, 31 to 34 for a
# compressed one, each the key's recovery id above the first.
LEGACY_HEADERS = (27, 34)
LEGACY_MAGIC = b"Bitcoin Signed Message:\n"
# The sighash types checked: BIP-341's default, given by a 64 byte
# signature, and ALL, which signs the same message with its own byte. A
# wallet signing a message uses one of the two; any other type is not
# checked, and its signature does not count.
SIGHASH_DEFAULT, SIGHASH_ALL = 0x00, 0x01


class Form(Enum):
    SIMPLE = "smp"
    FULL = "ful"
    LEGACY = "legacy"


# The signatures checked in full and found not to hold, the oldest forgotten
# first: a 32 byte hash of each, so the whole holds under a megabyte.
REFUSED = 4096
_refused: dict[bytes, None] = {}
_lock = threading.Lock()


def signs_bitcoin(
    bitcoin_address: BitcoinAddress, message: bytes, signature: str, curve: Curve | None = None
) -> bool:
    """Whether signature is a BIP-322 signature by bitcoin_address of message, in a form
    the Fuzz text counts and of a spend this module checks. curve counts the
    signature checks made; one that did not hold before costs none."""
    given = (bitcoin_address, message, signature.encode("utf-8", "surrogatepass"))
    seen = _sha256(b"".join(len(part).to_bytes(8, "big") + part for part in given))
    if seen in _refused:
        return False
    held = _signs(bitcoin_address, message, signature, Curve() if curve is None else curve)
    if not held:
        with _lock:
            _refused[seen] = None
            while len(_refused) > REFUSED:
                del _refused[next(iter(_refused))]
    return held


def _signs(bitcoin_address: BitcoinAddress, message: bytes, signature: str, curve: Curve) -> bool:
    form, body = _form(bitcoin_address, signature)
    if form is None:
        return False
    data = _decoded(body)
    if data is None:
        return False
    if form is Form.LEGACY:
        return _legacy(bitcoin_address, message, data, curve)
    to_spend = to_spend_txid(bitcoin_address, message)
    if form is Form.SIMPLE:
        witness = _witness(data)
        version, script_sig = bytes(4), b""
    else:
        found = _full(data, to_spend)
        if found is None:
            return False
        version, script_sig, witness = found
    if witness is None:
        return False
    return _spends(bitcoin_address, to_spend, version, script_sig, witness, curve)


def _is_p2pkh(script: bytes) -> bool:
    return len(script) == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac"


def _form(bitcoin_address: BitcoinAddress, signature: str) -> tuple[Form | None, str]:
    """The form a signature is in and its base64 body; None for proof of funds
    and for simple on a P2PKH Bitcoin address, which never count."""
    prefix = signature[:3]
    if prefix == "pof":
        return None, ""
    if prefix == Form.FULL.value:
        return Form.FULL, signature[3:]
    if prefix == Form.SIMPLE.value:
        return (None if _is_p2pkh(bitcoin_address) else Form.SIMPLE), signature[3:]
    return (Form.LEGACY if _is_p2pkh(bitcoin_address) else Form.SIMPLE), signature


def _decoded(body: str) -> bytes | None:
    """The bytes body holds in base64, or None: also for a character past
    ASCII, and for a last character whose spare bits are not zero, which
    Bitcoin Core refuses, so one signature has one text."""
    try:
        data = base64.b64decode(body, validate=True)
    except ValueError:
        return None
    return data if base64.b64encode(data).decode() == body else None


# The two virtual transactions.


def to_spend_txid(script: bytes, message: bytes) -> bytes:
    """The txid of BIP-322's to_spend, in the byte order an outpoint holds it."""
    message_hash = bip340.tagged_hash(MESSAGE_TAG, message)
    raw = (
        bytes(4)  # version 0
        + b"\x01"
        + bytes(32)
        + b"\xff\xff\xff\xff"
        + wire.varint(34)
        + b"\x00\x20"
        + message_hash
        + bytes(4)  # sequence 0
        + b"\x01"
        + bytes(8)  # 0 sats
        + wire.varint(len(script))
        + script
        + bytes(4)  # lock time 0
    )
    return wire.sha256d(raw)


def simple_signature(stack: list[bytes]) -> str:
    """A simple signature of a witness stack, as an address record's bip322
    tag holds it: smp and the stack's serialization in base64."""
    serialized = wire.varint(len(stack)) + b"".join(wire.varint(len(i)) + i for i in stack)
    return Form.SIMPLE.value + base64.b64encode(serialized).decode()


def _witness(data: bytes) -> tuple[bytes, ...] | None:
    """The witness stack a simple signature serializes, or None when the
    bytes are not exactly one stack."""
    reader = wire.Reader(data)
    try:
        stack = _stack(reader)
    except RefusedError:
        return None
    return stack if reader.done() else None


def _stack(reader: wire.Reader) -> tuple[bytes, ...]:
    return tuple(reader.take(reader.varint()) for _ in range(reader.varint()))


def _full(data: bytes, to_spend: bytes) -> tuple[bytes, bytes, tuple[bytes, ...]] | None:
    """The version, scriptSig and witness of a full to_sign that spends
    to_spend as BIP-322 lays it out, at version 0 or 2, valid at time 0 and
    age 0; or None."""
    reader = wire.Reader(data)
    try:
        version = reader.take(4)
        segwit = data[4:6] == SEGWIT_MARKER
        if segwit:
            reader.take(2)
        count = reader.varint()
        outpoint = reader.take(36)
        script_sig = reader.take(reader.varint())
        sequence = reader.take(4)
        outputs = reader.varint()
        output = reader.take(8) + reader.take(reader.varint())
        stack = _stack(reader) if segwit else ()
        lock_time = reader.take(4)
    except RefusedError:
        return None
    laid_out = (
        version in FULL_VERSIONS
        # BIP-144 serializes a transaction with no witness without the marker.
        and (not segwit or bool(stack))
        and count == 1
        and outpoint == to_spend + bytes(4)
        and sequence == bytes(4)
        and outputs == 1
        and output == bytes(8) + OP_RETURN
        and lock_time == bytes(4)
        and reader.done()
    )
    return (version, script_sig, stack) if laid_out else None


# The spends.


def _spends(
    script: bytes,
    to_spend: bytes,
    version: bytes,
    script_sig: bytes,
    witness: tuple[bytes, ...],
    curve: Curve,
) -> bool:
    """to_sign, at this version, spending to_spend's one output of script with
    this scriptSig and witness, holds."""
    if _is_p2pkh(script):
        return not witness and _p2pkh(script, to_spend, version, script_sig, curve)
    if _is_p2sh(script):
        return _p2sh(script, to_spend, version, script_sig, witness, curve)
    if script_sig:
        return False
    return _witness_spend(script, to_spend, version, witness, curve)


def _is_p2sh(script: bytes) -> bool:
    return len(script) == 23 and script[:2] == b"\xa9\x14" and script[22:] == b"\x87"


def _witness_spend(
    program_script: bytes,
    to_spend: bytes,
    version: bytes,
    witness: tuple[bytes, ...],
    curve: Curve,
) -> bool:
    """A witness program's spend: P2TR's key path, P2WPKH, P2WSH, or a
    program no rule encumbers."""
    script = program_script
    if len(script) == 34 and script[:2] == b"\x51\x20":
        return _taproot_key_path(script, to_spend, version, witness, curve)
    if len(script) == 22 and script[:2] == b"\x00\x14":
        return _p2wpkh(script[2:], to_spend, version, witness, curve)
    if len(script) == 34 and script[:2] == b"\x00\x20":
        return _p2wsh(script[2:], to_spend, version, witness, curve)
    return _unencumbered(script)


def _unencumbered(script: bytes) -> bool:
    """A witness program of version 1 and a length other than 32: no
    consensus rule encumbers it (BIP-341), and BIP-322 forbids only witness
    versions above 1, which give inconclusive."""
    if not 4 <= len(script) <= 42 or script[1] != len(script) - 2:
        return False
    return script[0] == 0x51 and 2 <= script[1] <= 40 and script[1] != 32


def _p2sh(
    script: bytes,
    to_spend: bytes,
    version: bytes,
    script_sig: bytes,
    witness: tuple[bytes, ...],
    curve: Curve,
) -> bool:
    """A P2SH spend: a push-only scriptSig whose last push is the redeem
    script the address hashes. A redeem script that is a witness program is
    spent by the witness, its scriptSig that one push alone; any other runs
    on the pushes before it, with the legacy signature message."""
    pushed = script_pushes(script_sig)
    if not pushed or wire.hash160(pushed[-1]) != script[2:22]:
        return False
    redeem = pushed[-1]
    if _is_witness_program(redeem):
        return len(pushed) == 1 and _witness_spend(redeem, to_spend, version, witness, curve)
    if witness:
        return False

    def checksig(signature: bytes, key: bytes, script_code: bytes) -> bool:
        digest = _legacy_digest(script_code, to_spend, version)
        return _ecdsa_holds(signature, key, digest, curve, compressed=False)

    left = script_run(
        redeem, pushed[:-1], checksig, witness=False, version=int.from_bytes(version, "little")
    )
    return script_clean(left)


def _is_witness_program(script: bytes) -> bool:
    return (
        4 <= len(script) <= 42
        and (script[0] == 0 or 0x51 <= script[0] <= 0x60)
        and script[1] == len(script) - 2
    )


def _p2wsh(
    program: bytes, to_spend: bytes, version: bytes, witness: tuple[bytes, ...], curve: Curve
) -> bool:
    """A P2WSH spend: the witness's last element is the witness script whose
    SHA-256 is the program, run on the elements before it, with BIP-143's
    signature message."""
    if not witness or _sha256(witness[-1]) != program:
        return False
    witness_script = witness[-1]

    def checksig(signature: bytes, key: bytes, script_code: bytes) -> bool:
        digest = _bip143_digest(script_code, to_spend, version)
        return _ecdsa_holds(signature, key, digest, curve, compressed=True)

    left = script_run(
        witness_script,
        list(witness[:-1]),
        checksig,
        witness=True,
        version=int.from_bytes(version, "little"),
    )
    return script_clean(left)


def _ecdsa_holds(
    signature: bytes, key_bytes: bytes, digest: bytes, curve: Curve, *, compressed: bool
) -> bool:
    """An ECDSA signature with its sighash byte, ALL, strict DER and a low s
    (BIP-66, LOW_S), by a key in a strict encoding (STRICTENC), compressed in
    a witness script, of digest."""
    if not signature or signature[-1] != SIGHASH_ALL:
        return False
    if compressed and len(key_bytes) != 33:
        return False
    key = ecdsa.public_key(key_bytes)
    numbers = ecdsa.der(signature[:-1])
    if key is None or numbers is None or not ecdsa.low_s(numbers[1]):
        return False
    return curve.verify(digest, key, *numbers)


def _legacy_digest(script_code: bytes, to_spend: bytes, version: bytes) -> bytes:
    """The legacy signature message of to_sign's one input for script_code,
    sighash ALL, hashed twice."""
    preimage = (
        version
        + b"\x01"
        + to_spend
        + bytes(4)  # output 0
        + wire.varint(len(script_code))
        + script_code  # in place of the scriptSig
        + bytes(4)  # sequence 0
        + b"\x01"
        + TO_SIGN_OUTPUT
        + bytes(4)  # lock time 0
        + SIGHASH_ALL.to_bytes(4, "little")
    )
    return wire.sha256d(preimage)


def _bip143_digest(script_code: bytes, to_spend: bytes, version: bytes) -> bytes:
    """BIP-143's signature message of to_sign's one input for script_code,
    sighash ALL, hashed twice."""
    preimage = (
        version
        + wire.sha256d(to_spend + bytes(4))  # the outpoints
        + wire.sha256d(bytes(4))  # the sequences
        + to_spend
        + bytes(4)  # output 0
        + wire.varint(len(script_code))
        + script_code
        + bytes(8)  # 0 sats
        + bytes(4)  # sequence 0
        + wire.sha256d(TO_SIGN_OUTPUT)
        + bytes(4)  # lock time 0
        + SIGHASH_ALL.to_bytes(4, "little")
    )
    return wire.sha256d(preimage)


def _taproot_key_path(
    script: bytes,
    to_spend: bytes,
    version: bytes,
    witness: tuple[bytes, ...],
    curve: Curve,
) -> bool:
    """BIP-341's key path: one signature of 64 bytes, or 65 ending in ALL."""
    if len(witness) != 1 or len(witness[0]) not in (64, 65):
        return False
    signature = witness[0]
    sighash_type = signature[64] if len(signature) == 65 else SIGHASH_DEFAULT
    if len(signature) == 65 and sighash_type != SIGHASH_ALL:
        return False
    digest = _taproot_sighash(script, to_spend, version, sighash_type)
    return curve.schnorr(digest, script[2:], signature[:64])


def _taproot_sighash(script: bytes, to_spend: bytes, version: bytes, sighash_type: int) -> bytes:
    """BIP-341's signature message of to_sign's one input, key path, no
    annex, for the default type or ALL, which sign every input and output."""
    message = (
        b"\x00"  # epoch
        + bytes([sighash_type])
        + version
        + bytes(4)  # lock time 0
        + _sha256(to_spend + bytes(4))  # the outpoints
        + _sha256(bytes(8))  # the spent sats
        + _sha256(wire.varint(len(script)) + script)  # the spent scripts
        + _sha256(bytes(4))  # the sequences
        + _sha256(TO_SIGN_OUTPUT)
        + b"\x00"  # spend type: key path, no annex
        + bytes(4)  # input index 0
    )
    return bip340.tagged_hash("TapSighash", message)


def _p2wpkh(
    program: bytes, to_spend: bytes, version: bytes, witness: tuple[bytes, ...], curve: Curve
) -> bool:
    """A P2WPKH spend: a strict DER signature with a low s, ending in ALL,
    and the compressed key whose hash160 is the program, checked by
    BIP-143's signature message (BIP-322: LOW_S, STRICTENC)."""
    if len(witness) != 2 or not witness[0] or witness[0][-1] != SIGHASH_ALL:
        return False
    signature, key_bytes = witness
    key = ecdsa.public_key(key_bytes)
    numbers = ecdsa.der(signature[:-1])
    if len(key_bytes) != 33 or key is None or numbers is None or not ecdsa.low_s(numbers[1]):
        return False
    if wire.hash160(key_bytes) != program:
        return False
    script_code = b"\x19\x76\xa9\x14" + program + b"\x88\xac"
    preimage = (
        version
        + wire.sha256d(to_spend + bytes(4))  # the outpoints
        + wire.sha256d(bytes(4))  # the sequences
        + to_spend
        + bytes(4)  # output 0
        + script_code
        + bytes(8)  # 0 sats
        + bytes(4)  # sequence 0
        + wire.sha256d(TO_SIGN_OUTPUT)
        + bytes(4)  # lock time 0
        + SIGHASH_ALL.to_bytes(4, "little")
    )
    return curve.verify(wire.sha256d(preimage), key, *numbers)


def _p2pkh(script: bytes, to_spend: bytes, version: bytes, script_sig: bytes, curve: Curve) -> bool:
    """A P2PKH spend in the full form, checked by BIP-322's required rules:
    a scriptSig of two direct pushes, which CLEANSTACK and MINIMALDATA
    leave as the only push-only scriptSig that can hold, a strict DER
    signature with a low s ending in ALL, and a key in a strict encoding
    whose hash160 is the script's, checked by the legacy signature message
    (LOW_S, STRICTENC, NULLFAIL). A scriptSig with any other opcode is not
    checked, and does not count."""
    pushed = _two_pushes(script_sig)
    if pushed is None:
        return False
    signature, key_bytes = pushed
    if not signature or signature[-1] != SIGHASH_ALL:
        return False
    key = ecdsa.public_key(key_bytes)
    numbers = ecdsa.der(signature[:-1])
    if key is None or numbers is None or not ecdsa.low_s(numbers[1]):
        return False
    if wire.hash160(key_bytes) != script[3:23]:
        return False
    preimage = (
        version
        + b"\x01"
        + to_spend
        + bytes(4)  # output 0
        + wire.varint(len(script))
        + script  # the script code, in place of the scriptSig
        + bytes(4)  # sequence 0
        + b"\x01"
        + TO_SIGN_OUTPUT
        + bytes(4)  # lock time 0
        + SIGHASH_ALL.to_bytes(4, "little")
    )
    return curve.verify(wire.sha256d(preimage), key, *numbers)


def _two_pushes(script_sig: bytes) -> tuple[bytes, bytes] | None:
    """The data of a scriptSig that is two direct pushes of 1 to 75 bytes,
    and nothing else; or None."""
    found = []
    at = 0
    while at < len(script_sig):
        size = script_sig[at]
        if not 1 <= size <= 75 or at + 1 + size > len(script_sig):
            return None
        found.append(script_sig[at + 1 : at + 1 + size])
        at += 1 + size
    if len(found) != 2:
        return None
    return found[0], found[1]


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _legacy(script: bytes, message: bytes, data: bytes, curve: Curve) -> bool:
    """A Legacy signature, for a P2PKH script alone: a header of 27 to 34 and
    r and s, from which the key is recovered and hashed to the script's
    hash (Bitcoin Core's signmessage)."""
    if len(data) != 65 or not LEGACY_HEADERS[0] <= data[0] <= LEGACY_HEADERS[1]:
        return False
    header = data[0] - LEGACY_HEADERS[0]
    compressed = header >= 4
    r, s = int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:], "big")
    framed = wire.varint(len(LEGACY_MAGIC)) + LEGACY_MAGIC
    framed += wire.varint(len(message)) + message
    key = curve.recover(wire.sha256d(framed), r, s, header & 3)
    if key is None:
        return False
    return wire.hash160(ecdsa.serialized(key, compressed=compressed)) == script[3:23]
