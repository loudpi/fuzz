"""Outputs paying one Bitcoin address, read from transactions.

outputs(address, txs) returns one PatronageOutput per output paying the
Bitcoin address, with the key the transaction's Fuzz output names, if any,
and its depth. A client may show these rows for a publisher's Bitcoin
address; patronage as Fuzz counts it, net and confirmed only, is
loudpi.fuzz.model's.

It reads the typed transactions of loudpi.fuzz.bitcoin, whatever server sent
them. Esplora accepts a Bitcoin address in either case where the encoding
allows it, and writes outputs in canonical form, so they compare by canonical(): an
all uppercase address, as bech32 allows and QR codes carry, matches in
lowercase. Base58 is case sensitive, so a Bitcoin address with a lowercase
letter stays as typed.

Amounts are integer sats. Depth is the confirmations a row has at the tip;
a row is confirming below FINAL_DEPTH and final from it, an assumed value.
"""

from collections.abc import Iterable
from dataclasses import dataclass

from . import _fuzz as fuzz
from .bitcoin import Tx, dedupe

# Confirmations at which patronage shows as final, an assumed value.
FINAL_DEPTH = 6
UNCONFIRMED = "unconfirmed"
CONFIRMING = "confirming"
FINAL = "final"

# The highest dust limit of a standard output, in sats.
DUST_LIMIT = 546
MAX_SATS = 21_000_000 * 100_000_000


# Filter windows in blocks: 30 and 365 days of 144 blocks.
WINDOWS = {"30d": 4320, "365d": 52560, "all": None}


@dataclass(frozen=True)
class PatronageOutput:
    """One output paying the publisher's address."""

    txid: str
    vout: int
    sats: int
    # x-only key hex, or None when the transaction names no single valid patron.
    patron: str | None
    # (txid, vout) of every input the transaction spends, coinbase excluded.
    funding: tuple[tuple[str, int], ...]
    # Both None while the transaction sits in the mempool.
    height: int | None
    time: int | None
    # The prevout addresses of the inputs, in input order, each once.
    funders: tuple[str, ...] = ()
    # None while the transaction sits in the mempool.
    block_hash: str | None = None
    # The address the output pays, as the caller gave it.
    address: str = ""

    @property
    def confirmed(self) -> bool:
        return self.height is not None

    def depth(self, tip: int | None) -> int:
        """Confirmations at tip: 0 in the mempool, and never below 1 once
        confirmed, even when the tip read lags the block."""
        if self.height is None:
            return 0
        if tip is None:
            return 1
        return max(1, tip - self.height + 1)

    def state(self, tip: int | None) -> str:
        return state(self.depth(tip))


def state(depth: int) -> str:
    """unconfirmed at 0, confirming from 1 below FINAL_DEPTH, final from it."""
    if depth <= 0:
        return UNCONFIRMED
    return CONFIRMING if depth < FINAL_DEPTH else FINAL


def canonical(address: str) -> str:
    """The address as Esplora writes it in outputs: lowercase when typed all uppercase."""
    return address.lower() if address.upper() == address else address


def outputs(address: str, txs: Iterable[Tx]) -> list[PatronageOutput]:
    """One PatronageOutput per output paying address, in transaction order,
    one copy per txid with the confirmed copy kept."""
    target = canonical(address)
    rows = []
    for tx in dedupe(txs):
        paying = [
            (index, output)
            for index, output in enumerate(tx.outputs)
            if canonical(output.address or "") == target
        ]
        if not paying:
            continue
        patron = fuzz.patron(tx.outputs)
        at = tx.confirmation
        for index, output in paying:
            rows.append(
                PatronageOutput(
                    txid=tx.txid,
                    vout=index,
                    sats=output.sats,
                    patron=patron,
                    funding=tx.funding,
                    height=None if at is None else at.height,
                    time=None if at is None else at.time,
                    funders=tx.funders,
                    block_hash=None if at is None else at.block_hash,
                    address=address,
                )
            )
    return rows


def firsts(rows: Iterable[PatronageOutput]) -> dict[str, PatronageOutput]:
    """Each patron's first confirmed row by height, the earliest seen on a tie."""
    found: dict[str, PatronageOutput] = {}
    for row in rows:
        if row.patron is None or row.height is None:
            continue
        kept = found.get(row.patron)
        if kept is None or kept.height is None or row.height < kept.height:
            found[row.patron] = row
    return found
