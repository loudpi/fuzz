"""The model as a Fuzz client sitting Fuzz Test Vectors.

The test vectors' format is the Fuzz text's (https://cassius66.com/posts/fuzz/test-vectors.md).
ModelClient(situation) reads the situation through the model's own edges, each
Nostr event through loudpi.fuzz.model.events.event(), each transaction through
loudpi.fuzz.model.chain.transaction(), and the best chain through
loudpi.fuzz.model.view.best_chain(), into one View, then answers each reading
question it has a method for with the function of loudpi.fuzz.model.terms that
has its name. An event that does not hold counts for nothing, as the format
says. When the chain up to the tip cannot be read, stops is wrong-tip, and so
is each answer that reads the chain (Definitions And Test Vectors, Best chain and confirmed).
Every test vector reads mainnet (Definitions And Test Vectors, Bitcoin address), so the client
reads each situation on main. A test vector with no situation, a request alone,
is read as a View of nothing seen. The model reads the kinds the text fixes;
loudpi.fuzz.test_vectors refuses a test vectors file that gives any others. is_the_file
checks the bytes the situation offers for a file's hash. The model has no
method for the building questions, so loudpi.fuzz.test_vectors asks it none of them.
"""

from collections.abc import Mapping
from typing import Final

from .. import _fuzz as fuzz
from .. import drafts, test_vectors
from . import terms, values
from .chain import Block, Output, Transaction, transaction
from .events import held_events
from .values import BitcoinAddress, BitcoinNetwork, RefusedError, Txid, WrongTipError
from .view import View, best_chain, view

# The network the test vectors' situations are read on: every test vector reads mainnet.
CHAIN: Final[BitcoinNetwork] = "main"


class ModelClient:
    """The test vectors' reading answers in one situation, from the model."""

    def __init__(self, situation: test_vectors.Situation | None) -> None:
        # The bytes offered for a file's hash, by the label the answers name.
        self.files: dict[str, test_vectors.File] = {}
        if situation is None:
            self.view: View = view(CHAIN, (), (), ())
            return
        self.files = {offered.label: offered for offered in situation.files}
        signed = held_events(situation.events, CHAIN)
        transactions = transactions_of(situation)
        self.view = view(CHAIN, signed, transactions, confirmed_of(situation.chain))

    def is_publisher(self, key: str) -> bool:
        return terms.is_publisher(self.view, values.key(key))

    def patrons_of(self, key: str) -> Mapping[str, int] | test_vectors.WrongTip:
        try:
            found = terms.patrons_of(self.view, values.key(key))
        except WrongTipError:
            return test_vectors.WRONG_TIP
        return {str(k): int(s) for k, s in found.items()}

    def publishers_of(self, key: str) -> Mapping[str, int] | test_vectors.WrongTip:
        try:
            found = terms.publishers_of(self.view, values.key(key))
        except WrongTipError:
            return test_vectors.WRONG_TIP
        return {str(k): int(s) for k, s in found.items()}

    def is_withdrawn(self, coordinate: str) -> bool:
        return terms.is_withdrawn(self.view, values.coordinate(coordinate))

    def is_publication_list(self, coordinate: str) -> bool:
        return terms.is_publication_list(self.view, values.coordinate(coordinate))

    def items(self, coordinate: str) -> list[str]:
        return [str(item) for item in terms.items(self.view, values.coordinate(coordinate))]

    def proof_counts(self, key: str, txid: str) -> bool | test_vectors.WrongTip:
        try:
            return terms.proof_counts(self.view, values.key(key), values.txid(txid))
        except WrongTipError:
            return test_vectors.WRONG_TIP

    def stops(self) -> test_vectors.WrongTip | None:
        return test_vectors.WRONG_TIP if self.view.confirmed is None else None

    def is_the_file(self, label: str) -> bool:
        offered = self.files[label]
        return values.is_the_file(offered.bytes, values.file_hash(offered.hash))

    def publish(self, file_hash: str) -> test_vectors.Template:
        return template(drafts.publication(values.file_hash(file_hash)))

    def claim(self, txid: str) -> test_vectors.Template:
        return template(drafts.patron_proof(values.txid(txid)))

    def address_record(self, key: str, address: str, signature: str) -> test_vectors.Template:
        """The address record key is asked to sign for address. Fuzz asks no
        Fuzz client to refuse one (the draft's Rule 58 is cut); the signature
        names key, and Fuzz Publishing reads it once key signs."""
        return template(drafts.address_record(address, signature, CHAIN))

    def builds(self, payment: test_vectors.Payment) -> list[test_vectors.Output]:
        """The outputs of the payment drafts.plan builds at 1 sat/vB. Each
        input is a coin of a spender of its script; the request names no
        txid, so each coin takes one of its own."""
        coins = [
            drafts.Coin(Txid(f"{at + 1:064x}"), 0, values.sats(sats), spender_of(script))
            for at, (script, sats) in enumerate(payment.inputs)
        ]
        pay = [(BitcoinAddress(bytes.fromhex(script)), sats) for script, sats in payment.pay]
        found = drafts.plan(
            values.key(payment.name), pay, coins, spender_of(payment.change), 1, 1, "untouched"
        )
        fuzz_script = bytes.fromhex(fuzz.encode(payment.name))
        return [
            ("fuzz", payment.name)
            if output.script == fuzz_script
            else (output.sats, output.script.hex())
            for output in found.outputs
        ]


def spender_of(script: str) -> drafts.Spender:
    """The spender of an output script given in hex, with no public key."""
    return drafts.Spender(BitcoinAddress(bytes.fromhex(script)))


def template(draft: drafts.Draft) -> test_vectors.Template:
    """The test vectors' form of a draft."""
    return test_vectors.Template(draft.kind, draft.tags, draft.content)


def transactions_of(situation: test_vectors.Situation) -> list[Transaction]:
    """Each transaction of the situation the model can read."""
    found = []
    for given in situation.transactions:
        spends = [
            Output(bytes.fromhex(spent.script), values.sats(spent.sats)) for spent in given.prevouts
        ]
        try:
            found.append(transaction(bytes.fromhex(given.hex), spends))
        except RefusedError:
            continue
    return found


def confirmed_of(chain: test_vectors.Chain) -> frozenset[values.Txid] | None:
    """The txids on the situation's best chain, or None when it has none."""
    blocks = [
        Block(
            hash=values.block_hash(block.hash),
            prev=values.block_hash(block.prev),
            txids=tuple(values.txid(t) for t in block.txids),
        )
        for block in chain.blocks
    ]
    return best_chain(values.block_hash(chain.tip), blocks)
