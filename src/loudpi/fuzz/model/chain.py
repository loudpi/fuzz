"""What a Fuzz client sees of Bitcoin: transactions, their outputs, and blocks.

A Transaction holds what Fuzz reads of one transaction: its txid, its
outputs (loudpi.fuzz.wire.Output, the one output type), and for each input
the output it spends, since a patronage's net
weighs what a transaction pays a Bitcoin address against what it spends from it. A Block
holds its hash, the hash below it and its txids. transaction() is the edge
from raw hex and the spent outputs, read() the edge from a bitcoin.Tx a chain
client sent: a Transaction out of either, or RefusedError.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from .. import bitcoin, wire
from ..wire import Output as Output
from . import values
from .values import BlockHash, RefusedError, Txid


@dataclass(frozen=True)
class Transaction:
    """One transaction, with the output each of its inputs spends, in input order."""

    txid: Txid
    outputs: tuple[Output, ...]
    spends: tuple[Output, ...]


@dataclass(frozen=True)
class Block:
    """A block a Fuzz client knows: its hash, the hash of the block below
    it, and its txids. The hash is taken as given, never checked."""

    hash: BlockHash
    prev: BlockHash
    txids: tuple[Txid, ...]


def transaction(raw: bytes, spends: Sequence[Output]) -> Transaction:
    """The Transaction of raw bytes, with or without witness, given the output
    each input spends, in input order; or RefusedError."""
    parsed = wire.read(raw)
    if len(spends) != len(parsed.inputs):
        raise RefusedError(
            f"{parsed.txid}: {len(spends)} spent outputs for {len(parsed.inputs)} inputs"
        )
    return Transaction(parsed.txid, parsed.outputs, tuple(spends))


def read(tx: bitcoin.Tx) -> Transaction:
    """The Transaction of a Tx a chain client sent, or RefusedError.

    Every input but a coinbase's must carry the output it spends, since the
    net cannot be judged without it. The address text a server adds
    to an output is never read: a Bitcoin address is its script.
    """
    spends: list[Output] = []
    for tx_input in tx.inputs:
        if tx_input.outpoint is None:
            continue
        if tx_input.spent is None:
            raise RefusedError(f"{tx.txid}: an input does not carry the output it spends")
        spends.append(output_of(tx_input.spent))
    try:
        txid = values.txid(tx.txid)
    except values.RefusedError as error:
        raise RefusedError(str(error)) from error
    return Transaction(txid, tuple(output_of(output) for output in tx.outputs), tuple(spends))


def output_of(output: bitcoin.TxOutput) -> Output:
    """The Output of a TxOutput: its script as bytes and its sats, or RefusedError."""
    try:
        return Output(bytes.fromhex(output.script), values.sats(output.sats))
    except (ValueError, values.RefusedError) as error:
        raise RefusedError(f"an output does not read: {error}") from error
