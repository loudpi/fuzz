"""The writer vectors against the payment writer and the outbox relays.

fixtures/writer/vectors.json was recorded on regtest. Each PSBT there is the
one Bitcoin Core writes from the vector's input with createrawtransaction,
converttopsbt and walletprocesspsbt, and bitcoind would relay it once signed.
psbt.build() must give the same bytes from the same input: the coins, the
payments, the named key, the fee rate and the layout, which fixes each choice
the writer makes that the bytes alone leave open. A payment that is a script
and no address is refused, and so is a key off the curve.

loudpi-fuzz signs no input and takes no payjoin proposal, so it judges neither a
signature's sighash type nor a proposal: w-payjoin-refuse is read here only
for what its PSBTs hold. The event writer vectors run through the newest
relay list's write relays, at most 20 of them.
"""

import json
import unittest
from pathlib import Path

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import psbt, wire
from loudpi.fuzz.adapters import _outbox as relays
from loudpi.fuzz.bitcoin import Confirmation, Unspent
from loudpi.fuzz.events import nip01
from loudpi.fuzz.events.nip01 import JsonObject
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    Key,
    RefusedError,
    Txid,
    bitcoin_address,
    bitcoin_network,
)

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "fixtures" / "writer" / "vectors.json").read_text())
BY_ID = {vector["id"]: vector for vector in VECTORS}
KEY = BY_ID["w-build"]["input"]["key"]
IDS = [
    "w-build",
    "w-second-op-return",
    "w-off-curve-key",
    "w-sighash",
    "w-payjoin-refuse",
    "w-write-relays",
    "w-write-relays-bound",
]
# The fields of an input map by name, as their key type (BIP 174).
FIELDS = {
    "PSBT_IN_NON_WITNESS_UTXO": psbt.IN_NON_WITNESS_UTXO,
    "PSBT_IN_WITNESS_UTXO": psbt.IN_WITNESS_UTXO,
    "PSBT_IN_TAP_INTERNAL_KEY": psbt.IN_TAP_INTERNAL_KEY,
}
IN_SIGHASH_TYPE = 0x03
FEE_RATE_CAP = 100  # sat/vB, over every vector's rate


def spender_of(given: JsonObject) -> psbt.Spender:
    """The spender a payment writer vector's input names, read on its network."""
    network = bitcoin_network(given["network"])
    address = bitcoin_address(given["spender"]["address"], network)
    return psbt.Spender(address, bytes.fromhex(given["spender"]["pubkey"]))


def line_of(line: JsonObject, network: str) -> tuple[BitcoinAddress, int]:
    """A payment line: a Bitcoin address read on network, or a bare script."""
    if "address" in line:
        return bitcoin_address(line["address"], bitcoin_network(network)), line["sats"]
    return BitcoinAddress(bytes.fromhex(line["script"])), line["sats"]


def built(given: JsonObject) -> tuple[psbt.TransactionPlan, bytes]:
    """The writer's plan for a payment writer vector's input, its outputs in
    the order the vector's layout fixes, and its PSBT; or RefusedError."""
    spender = spender_of(given)
    # The vector's coins are confirmed, at a height it does not name.
    utxos = [
        Unspent(c["txid"], c["vout"], c["value"], Confirmation(1, None, None))
        for c in given["coins"]
    ]
    coins = psbt.coins(utxos, spender)
    previous = {Txid(c["txid"]): bytes.fromhex(c["tx"]) for c in given["coins"]}
    lines = [line_of(line, given["network"]) for line in given["payments"]]
    key = Key(given["key"])
    rate = given["fee_rate"]
    planned = psbt.plan(key, lines, coins, spender, rate, FEE_RATE_CAP, "untouched")
    return planned, psbt.psbt(planned, previous)


def layout(given: JsonObject) -> JsonObject:
    """The layout the writer writes for a payment writer vector's input: the
    choices psbt.build() makes that the bytes alone leave open."""
    spender = spender_of(given)
    fields = ["PSBT_IN_WITNESS_UTXO"]
    if spender.input_type == psbt.P2TR:
        fields.append("PSBT_IN_TAP_INTERNAL_KEY")
    else:
        fields.insert(0, "PSBT_IN_NON_WITNESS_UTXO")
    return {
        "version": psbt.VERSION,
        "locktime": 0,
        "sequence": psbt.SEQUENCE,
        "outputs": [*range(len(given["payments"])), "fuzz"],
        "input_fields": fields,
    }


def decoded(hex_psbt: str) -> psbt.Decoded:
    return psbt.decode(bytes.fromhex(hex_psbt))


class Vectors(unittest.TestCase):
    def test_the_file_holds_the_listed_vectors(self) -> None:
        self.assertEqual([vector["id"] for vector in VECTORS], IDS)
        for vector in VECTORS:
            with self.subTest(vector["id"]):
                self.assertEqual(vector["fuzz"], fuzz.VERSION)
                self.assertIn(vector["class"], ("payment writer", "event writer"))

    def test_every_coin_is_its_raw_transaction(self) -> None:
        for vector in VECTORS:
            for coin in vector["input"].get("coins", ()):
                with self.subTest(vector["id"]):
                    tx = wire.read(bytes.fromhex(coin["tx"]))
                    self.assertEqual(tx.txid, coin["txid"])
                    self.assertEqual(tx.outputs[coin["vout"]].sats, coin["value"])


class PaymentWriter(unittest.TestCase):
    def test_each_input_lays_out_what_the_writer_writes(self) -> None:
        for vector in VECTORS:
            if "layout" not in vector["input"]:
                continue
            with self.subTest(vector["id"]):
                self.assertEqual(vector["input"]["layout"], layout(vector["input"]))

    def test_the_psbt_follows_from_the_layout(self) -> None:
        # The bytes hold each choice the layout fixes, so a writer that takes
        # the input writes them, whatever it would choose on its own.
        for name in ("w-build", "w-sighash"):
            vector = BY_ID[name]
            laid = vector["input"]["layout"]
            held = decoded(vector["expected"]["psbt"])
            tx = held.tx
            with self.subTest(name):
                self.assertEqual((tx.version, tx.locktime), (laid["version"], 0))
                self.assertEqual([i.sequence for i in tx.inputs], [laid["sequence"]])
                payments = [
                    bytes(line_of(line, vector["input"]["network"])[0])
                    for line in vector["input"]["payments"]
                ]
                fuzz_output = bytes.fromhex(fuzz.encode(vector["input"]["key"]))
                wanted = [fuzz_output if at == "fuzz" else payments[at] for at in laid["outputs"]]
                self.assertEqual([o.script for o in tx.outputs], wanted)
                fields = [FIELDS[field] for field in laid["input_fields"]]
                self.assertEqual([list(item) for item in held.inputs], [fields])

    def test_the_writer_writes_the_exact_psbt(self) -> None:
        for name in ("w-build", "w-sighash"):
            vector = BY_ID[name]
            with self.subTest(name):
                _, written = built(vector["input"])
                self.assertEqual(written.hex(), vector["expected"]["psbt"])

    def test_the_psbt_holds_one_fuzz_output_of_no_sats(self) -> None:
        for name in ("w-build", "w-sighash"):
            with self.subTest(name):
                outputs = decoded(BY_ID[name]["expected"]["psbt"]).tx.outputs
                found = [(o.sats, o.script) for o in outputs if o.script[:1] == b"\x6a"]
                self.assertEqual(found, [(0, bytes.fromhex(fuzz.encode(KEY)))])

    def test_the_change_under_dust_goes_to_the_fee(self) -> None:
        # The PSBT pays the payments and the Fuzz output, and no change.
        vector = BY_ID["w-build"]
        plan, _ = built(vector["input"])
        paid = sum(line["sats"] for line in vector["input"]["payments"])
        self.assertEqual(plan.change, 0)
        self.assertEqual(plan.fee, vector["input"]["coins"][0]["value"] - paid)
        self.assertEqual(len(plan.outputs), len(vector["input"]["payments"]) + 1)

    def test_a_payment_that_starts_with_6a_is_refused(self) -> None:
        vector = BY_ID["w-second-op-return"]
        self.assertEqual(vector["expected"], {"outcome": "refused"})
        scripts = [line["script"] for line in vector["input"]["payments"] if "script" in line]
        self.assertEqual([script[:2] for script in scripts], ["6a"])
        with self.assertRaisesRegex(RefusedError, "is not an address"):
            built(vector["input"])

    def test_a_key_off_the_curve_is_refused(self) -> None:
        # fuzz.encode() writes only a key that lifts to a point.
        vector = BY_ID["w-off-curve-key"]
        self.assertEqual(vector["expected"], {"outcome": "refused"})
        self.assertIsNone(fuzz.decode("6a24" + fuzz.PREFIX.hex() + vector["input"]["key"]))
        with self.assertRaisesRegex(ValueError, "not a valid 32 byte x-only public key"):
            built(vector["input"])

    def test_no_sighash_type_is_set_whatever_is_asked(self) -> None:
        # The writer takes no sighash request and writes no PSBT_IN_SIGHASH_TYPE.
        vector = BY_ID["w-sighash"]
        self.assertEqual(vector["input"]["sighash"], "SIGHASH_NONE")
        held = decoded(vector["expected"]["psbt"])
        self.assertIn(psbt.IN_TAP_INTERNAL_KEY, held.inputs[0])
        self.assertEqual([i for i in held.inputs if IN_SIGHASH_TYPE in i], [])

    def test_the_payjoin_original_is_the_built_psbt_and_each_proposal_adds_an_input(self) -> None:
        # BIP 78: the original is w-build's PSBT, signed and finalized, and
        # each proposal keeps the spender's input and adds the receiver's.
        vector = BY_ID["w-payjoin-refuse"]
        original = decoded(vector["input"]["original"]).tx
        self.assertEqual(original, decoded(BY_ID["w-build"]["expected"]["psbt"]).tx)
        self.assertEqual(len(vector["input"]["proposals"]), len(vector["expected"]["outcomes"]))
        for at, proposal in enumerate(vector["input"]["proposals"]):
            with self.subTest(at=at):
                tx = decoded(proposal).tx
                self.assertEqual(tx.inputs[0], original.inputs[0])
                self.assertEqual(len(tx.inputs), 2)


class EventWriter(unittest.TestCase):
    def test_the_write_relays_of_the_newest_list(self) -> None:
        vector = BY_ID["w-write-relays"]
        given = vector["input"]
        for event in [given["event"], *given["lists"]]:
            self.assertTrue(nip01.verify(event))
        found = relays.outboxes(given["lists"])[given["event"]["pubkey"]]
        self.assertEqual(list(found), vector["expected"]["includes"])

    def test_the_first_20_write_relays_of_a_longer_list(self) -> None:
        # The list names 24 write relays; a writer publishes to the first 20,
        # in list order. The relay adapter reads the same 20, MAX_OUTBOX in
        # adapters/relays.py.
        vector = BY_ID["w-write-relays-bound"]
        given = vector["input"]
        for event in [given["event"], *given["lists"]]:
            self.assertTrue(nip01.verify(event))
        found = relays.outboxes(given["lists"])[given["event"]["pubkey"]]
        self.assertEqual(len(found), 24)
        self.assertEqual(len(vector["expected"]["includes"]), 20)
        self.assertEqual(list(found[:20]), vector["expected"]["includes"])


if __name__ == "__main__":
    unittest.main()
