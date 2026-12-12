"""BIP-322's to_spend and to_sign and a witness's serialization, written
here apart from the library's model.bip322 and wallets, so the sandbox's
wallet signs with code the library's reader did not write: a reader never
agrees only with its own writer. bitcoind
signs to_sign; this file only lays out the bytes, as BIP-322 gives them."""

import base64
import hashlib

from ..model.values import RefusedError

TAG = hashlib.sha256(b"BIP0322-signed-message").digest()


def compact(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def pushed(data: bytes) -> bytes:
    if len(data) > 75:
        raise RefusedError("a push over 75 bytes is not needed here")
    return bytes([len(data)]) + data


def message_hash(message: bytes) -> bytes:
    return hashlib.sha256(TAG + TAG + message).digest()


def to_spend(script: bytes, message: bytes) -> bytes:
    """to_spend's serialization: version 0, one input spending 0..0:0xFFFFFFFF
    with scriptSig OP_0 PUSH32(message hash), sequence 0, one output of 0
    sats to script, lock time 0."""
    script_sig = b"\x00" + pushed(message_hash(message))
    return (
        bytes(4)
        + b"\x01"
        + bytes(32)
        + b"\xff\xff\xff\xff"
        + compact(len(script_sig))
        + script_sig
        + bytes(4)
        + b"\x01"
        + bytes(8)
        + compact(len(script))
        + script
        + bytes(4)
    )


def to_sign_psbt(script: bytes, message: bytes) -> str:
    """to_sign as an unsigned PSBT in base64, its input's witness UTXO the
    output of to_spend, for bitcoind's walletprocesspsbt."""
    spent = hashlib.sha256(hashlib.sha256(to_spend(script, message)).digest()).digest()
    unsigned = (
        bytes(4)
        + b"\x01"
        + spent
        + bytes(4)
        + b"\x00"
        + bytes(4)
        + b"\x01"
        + bytes(8)
        + b"\x01\x6a"
        + bytes(4)
    )
    utxo = bytes(8) + compact(len(script)) + script

    def pair(key: bytes, value: bytes) -> bytes:
        return compact(len(key)) + key + compact(len(value)) + value

    return base64.b64encode(
        b"psbt\xff" + pair(b"\x00", unsigned) + b"\x00" + pair(b"\x01", utxo) + b"\x00" + b"\x00"
    ).decode()


def simple(stack: list[bytes]) -> str:
    """A simple BIP-322 signature of a witness stack: smp, then base64."""
    serialized = compact(len(stack)) + b"".join(compact(len(item)) + item for item in stack)
    return "smp" + base64.b64encode(serialized).decode()
