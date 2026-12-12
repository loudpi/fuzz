"""The Wallet adapter: what signs for a Bitcoin address for a caller. The
library signs Bitcoin only through a Wallet the caller passes in per call.

WifWallet(wif, chain) is a single-key bdkpython descriptor wallet, wpkh or
tr, for scripts and test networks. The key: the caller's own wallet key, as
WIF · in their process, inside bdkpython's descriptor and wallet, for as
long as they keep the WifWallet · read by that process alone. It signs a
PSBT through bdkpython, and a BIP-322 message by signing BIP-322's to_sign
through bdkpython too, so no signing is written here. Its repr shows the
Bitcoin address alone, copy gives the same object and pickle refuses.
"""

import base64
import json
from typing import Literal

import bdkpython

from . import psbt, wire
from .adapters._held import KeyHolder
from .model import bip322
from .model.values import (
    BDK_NETWORK,
    WIF,
    BitcoinAddress,
    BitcoinNetwork,
    RefusedError,
    address_text,
    script_type,
)

# BIP-341 commits to every input's amount, so a taproot input needs no
# previous transaction; a segwit v0 signature commits to its own input's
# amount alone, so sign_psbt asks each v0 input's previous transaction itself
# (psbt.psbt() always gives it) before bdkpython, told to trust the witness
# UTXO, signs. BIP-322's to_sign, signed by sign_message, spends to_spend, a
# transaction that never exists, so it has none. bdkpython finalizes what it
# signs.
SIGN = bdkpython.SignOptions(
    trust_witness_utxo=True,
    assume_height=None,
    allow_all_sighashes=False,
    try_finalize=True,
    sign_with_tap_internal_key=True,
    allow_grinding=True,
)
DESCRIPTORS: dict[str, str] = {"p2wpkh": "wpkh", "p2tr": "tr"}


class WifWallet(KeyHolder):
    """A wallet of one key, given as WIF, that pays from and signs for one
    P2WPKH or P2TR Bitcoin address."""

    def __init__(
        self, wif: str, chain: BitcoinNetwork, *, script: Literal["p2wpkh", "p2tr"] = "p2wpkh"
    ) -> None:
        kind = bdkpython.NetworkKind.MAIN if chain == "main" else bdkpython.NetworkKind.TEST
        # bdkpython takes a test network's WIF on mainnet; its first letter
        # tells: 5, K or L on mainnet, 9 or c on the test networks.
        if not WIF.fullmatch(wif) or (wif[0] in "5KL") != (chain == "main"):
            raise RefusedError("WifWallet: not a WIF private key of that network")
        try:
            descriptor = bdkpython.Descriptor(f"{DESCRIPTORS[script]}({wif})", kind)
            wallet = bdkpython.Wallet.create_single(
                descriptor, BDK_NETWORK[chain], bdkpython.Persister.new_in_memory()
            )
        except bdkpython.DescriptorError, bdkpython.DescriptorKeyError, KeyError:
            raise RefusedError("WifWallet: not a WIF private key of that network") from None
        self._wallet = wallet
        self.chain = chain
        found = wallet.peek_address(bdkpython.KeychainKind.EXTERNAL, 0).address
        self._address = BitcoinAddress(found.script_pubkey().to_bytes())

    @property
    def bitcoin_address(self) -> BitcoinAddress:
        return self._address

    def sign_psbt(self, unsigned: bytes) -> bytes:
        """The PSBT with each input signed and finalized. RefusedError when it
        does not read, when an input spends another address, since bdkpython
        would sign that too, when a segwit v0 input lacks its previous
        transaction, or when an input does not finalize."""
        try:
            found = bdkpython.Psbt(base64.b64encode(unsigned).decode())
        except bdkpython.PsbtParseError:
            raise RefusedError("WifWallet: the PSBT does not read") from None
        own = own_inputs(found, self._address)
        if not own:
            raise RefusedError("WifWallet: the PSBT has no input of this wallet's address")
        if len(own) != len(found.input()):
            # bdkpython's single-key wallet signs every input it can hash,
            # another address's among them, so it is given only its own.
            raise RefusedError("WifWallet: the PSBT has an input of another address")
        if script_type(self._address) == "p2wpkh" and not previous_hold(unsigned):
            raise RefusedError(
                "WifWallet: a segwit v0 input lacks its previous transaction, or carries"
                " one that is not the transaction it spends"
            )
        return self._signed(found)

    def _signed(self, found: bdkpython.Psbt) -> bytes:
        try:
            self._wallet.sign(found, SIGN)
        except bdkpython.SignerError:
            raise RefusedError("WifWallet: the PSBT does not sign") from None
        if not all(entry[-1] for entry in signatures(found)):
            raise RefusedError("WifWallet: an input of this wallet's address did not finalize")
        return base64.b64decode(found.serialize())

    def sign_message(self, message: bytes) -> str:
        """A BIP-322 simple signature of message by this Bitcoin address, in
        the form an address record's bip322 tag holds."""
        signed = self._signed(
            bdkpython.Psbt(base64.b64encode(to_sign(self._address, message)).decode())
        )
        try:
            transaction = bdkpython.Psbt(base64.b64encode(signed).decode()).extract_tx()
        except bdkpython.ExtractTxError:
            raise RefusedError("WifWallet: BIP-322's to_sign did not finalize") from None
        stack = [bytes(item) for item in transaction.input()[0].witness]
        return bip322.simple_signature(stack)

    def __repr__(self) -> str:
        return f"WifWallet(bitcoin_address={address_text(self._address, self.chain)})"


def own_inputs(found: bdkpython.Psbt, address: BitcoinAddress) -> list[int]:
    """The indexes of the inputs of found that spend address, by the output
    each spends: its witness UTXO, or its previous transaction's output."""
    data = json.loads(found.json_serialize())
    own = []
    for index, entry in enumerate(data["inputs"]):
        spent = entry.get("witness_utxo")
        if spent is None and entry.get("non_witness_utxo"):
            vout = int(data["unsigned_tx"]["input"][index]["previous_output"].rsplit(":", 1)[1])
            spent = entry["non_witness_utxo"]["output"][vout]
        if spent is not None and spent["script_pubkey"] == bytes(address).hex():
            own.append(index)
    return own


def previous_hold(unsigned: bytes) -> bool:
    """Whether each input of the PSBT carries its previous transaction, and
    that transaction is the one the input spends: its txid the outpoint's,
    and its output at the outpoint the witness UTXO, when one is given. Read
    by the library's own PSBT decoder, not left to bdkpython."""
    try:
        decoded = psbt.decode(unsigned)
        for spent, fields in zip(decoded.tx.inputs, decoded.inputs, strict=True):
            raw = fields.get(psbt.IN_NON_WITNESS_UTXO)
            if raw is None:
                return False
            previous = wire.read(raw)
            if previous.txid != spent.txid or spent.vout >= len(previous.outputs):
                return False
            output = previous.outputs[spent.vout]
            held = output.sats.to_bytes(8, "little") + wire.varint(len(output.script))
            given = fields.get(psbt.IN_WITNESS_UTXO)
            if given is not None and given != held + output.script:
                return False
    except RefusedError, ValueError:
        return False
    return True


# The fields of a PSBT input that hold a signature, partial or final.
SIGNED = ("partial_sigs", "tap_key_sig", "final_script_witness")


def signatures(found: bdkpython.Psbt) -> list[tuple[bool, ...]]:
    """Which signature fields each input of found holds, the final witness
    last."""
    inputs = json.loads(found.json_serialize())["inputs"]
    return [tuple(bool(entry.get(name)) for name in SIGNED) for entry in inputs]


def to_sign(address: BitcoinAddress, message: bytes) -> bytes:
    """BIP-322's to_sign for address and message, as an unsigned PSBT: version
    0, spending to_spend's one output of 0 sats to address, with sequence 0,
    one output of 0 sats to OP_RETURN, lock time 0."""
    spent = bip322.to_spend_txid(address, message)
    unsigned = (
        bytes(4)
        + b"\x01"
        + spent
        + bytes(4)
        + b"\x00"
        + bytes(4)
        + b"\x01"
        + bip322.TO_SIGN_OUTPUT
        + bytes(4)
    )
    utxo = bytes(8) + wire.varint(len(address)) + bytes(address)
    return (
        psbt.MAGIC
        + psbt.key_value(bytes([psbt.GLOBAL_UNSIGNED_TX]), unsigned)
        + b"\x00"
        + psbt.key_value(bytes([psbt.IN_WITNESS_UTXO]), utxo)
        + b"\x00"
        + b"\x00"
    )
