"""Ledger tests on the Esplora bodies recorded in fixtures/ledger/.

The recording pays one regtest publisher address case by case. Its setup
mines 102 blocks first, so the heights below are fixed: the first payment
confirms at 103.
"""

import json
import unittest
from pathlib import Path
from typing import ClassVar

from loudpi.fuzz import _ledger as ledger
from loudpi.fuzz.adapters import esplora
from loudpi.fuzz.bitcoin import Tx
from loudpi.fuzz.events.nip01 import JsonObject

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "ledger"

# The x coordinates of G, 2G and 3G on secp256k1, all valid patron keys.
PATRON_A = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
PATRON_B = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
PATRON_C = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"


def load(name: str) -> tuple[str, list[JsonObject]]:
    """The publisher address and the transactions of one fixture."""
    body = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return body["address"], body["txs"]


def read(bodies: list[JsonObject]) -> list[Tx]:
    """The recorded Esplora transactions, read through the Esplora client's edge."""
    found = [esplora.transaction_of(body) for body in bodies]
    assert all(found), "a recorded transaction does not parse"
    return [tx for tx in found if tx is not None]


def rows(name: str) -> list[ledger.PatronageOutput]:
    address, txs = load(name)
    return ledger.outputs(address, read(txs))


class Outputs(unittest.TestCase):
    def test_one_fuzz_output_names_the_patron(self) -> None:
        address, txs = load("one_fuzz_output")
        [row] = ledger.outputs(address, read(txs))
        self.assertEqual(row.txid, txs[0]["txid"])
        self.assertEqual(row.vout, 0)
        self.assertEqual(row.sats, 10000)
        self.assertEqual(row.patron, PATRON_A)
        self.assertEqual(row.height, 103)
        self.assertEqual(row.time, txs[0]["status"]["block_time"])
        self.assertTrue(row.confirmed)

    def test_a_fuzz_output_with_a_value_still_names_the_patron(self) -> None:
        # Decoder rule 5: the value of the Fuzz output is ignored.
        address, txs = load("valued_fuzz_output")
        self.assertEqual(txs[0]["vout"][1]["value"], 546)
        [row] = ledger.outputs(address, read(txs))
        self.assertEqual((row.vout, row.sats, row.patron), (0, 10000, PATRON_A))

    def test_funding_outpoints_are_kept(self) -> None:
        address, txs = load("pays_twice")
        spent = tuple((tx_input["txid"], tx_input["vout"]) for tx_input in txs[0]["vin"])
        for row in ledger.outputs(address, read(txs)):
            self.assertEqual(row.funding, spent)

    def test_two_fuzz_outputs_give_an_unattributed_row(self) -> None:
        [row] = rows("two_fuzz_outputs")
        self.assertEqual((row.vout, row.sats), (1, 5000))
        self.assertIsNone(row.patron)

    def test_a_non_fuzz_op_return_names_no_patron(self) -> None:
        note_only, note_and_fuzz = rows("other_op_return")
        self.assertEqual(note_only.sats, 3000)
        self.assertIsNone(note_only.patron)
        self.assertEqual(note_and_fuzz.sats, 4000)
        self.assertEqual(note_and_fuzz.patron, PATRON_B)

    def test_a_transaction_paying_the_address_twice_gives_two_rows(self) -> None:
        first, second = rows("pays_twice")
        self.assertEqual(first.txid, second.txid)
        self.assertEqual((first.vout, first.sats), (0, 2000))
        self.assertEqual((second.vout, second.sats), (2, 3000))
        self.assertEqual({first.patron, second.patron}, {PATRON_A})

    def test_a_spend_from_the_address_adds_nothing(self) -> None:
        address, txs = load("spend_from_address")
        self.assertEqual(ledger.outputs(address, read(txs[:1])), [])

    def test_change_back_to_the_address_is_not_excluded(self) -> None:
        address, txs = load("spend_from_address")
        [row] = ledger.outputs(address, read(txs[1:]))
        self.assertEqual((row.vout, row.sats), (1, 1812))
        self.assertIsNone(row.patron)

    def test_mempool_rows_have_no_height_or_time(self) -> None:
        mempool_a, mempool_unattributed, confirmed = rows("mempool")
        for row in (mempool_a, mempool_unattributed):
            self.assertIsNone(row.height)
            self.assertIsNone(row.time)
            self.assertFalse(row.confirmed)
        self.assertEqual(mempool_a.patron, PATRON_A)
        self.assertTrue(confirmed.confirmed)

    def test_dedupe_keeps_the_confirmed_copy(self) -> None:
        address, txs = load("dedupe")
        mempool_copy, confirmed_copy = txs[0], txs[1]
        for order in ([mempool_copy, confirmed_copy], [confirmed_copy, mempool_copy]):
            [row] = ledger.outputs(address, read(order))
            self.assertEqual(row.height, 111)
            self.assertEqual(row.sats, 7000)
        self.assertEqual(len(ledger.outputs(address, read(txs))), 1)

    def test_dedupe_keeps_first_seen_order(self) -> None:
        address, txs = load("history")
        doubled = txs + txs[:1]
        self.assertEqual(ledger.outputs(address, read(doubled)), ledger.outputs(address, read(txs)))

    def test_other_addresses_give_no_rows(self) -> None:
        _, txs = load("history")
        self.assertEqual(ledger.outputs("bcrt1qnottheauthor0000000000", read(txs)), [])

    def test_accepts_any_iterable(self) -> None:
        address, txs = load("history")
        self.assertEqual(
            ledger.outputs(address, iter(read(txs))), ledger.outputs(address, read(txs))
        )

    def test_sats_are_integers(self) -> None:
        for name in ("one_fuzz_output", "pays_twice", "history"):
            for row in rows(name):
                self.assertIs(type(row.sats), int)

    def test_a_coinbase_has_no_funding_outpoints(self) -> None:
        address, txs = load("one_fuzz_output")
        tx = json.loads(json.dumps(txs[0]))
        tx["vin"] = [{"txid": "00" * 32, "vout": 4294967295, "is_coinbase": True}]
        [row] = ledger.outputs(address, read([tx]))
        self.assertEqual(row.funding, ())

    def test_rows_are_frozen(self) -> None:
        [row] = rows("one_fuzz_output")
        with self.assertRaises(AttributeError):
            row.sats = 1  # type: ignore[misc]  # refused, as tested


VECTORS = Path(__file__).resolve().parent.parent / "fixtures" / "vectors" / "regtest-history.json"

# The x coordinates of 4G, 5G and 6G.
PATRON_D = "e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
PATRON_E = "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
PATRON_F = "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556"


class Recorded(unittest.TestCase):
    """The recorded regtest history, read as rows of one Bitcoin address.

    1G paid 10000 sats, then 4320 blocks passed. 2G (5000) and 3G (7000)
    share a block, 2G first. One parent funds 4G (6000) and 5G (4000) in one
    block, 6G (2000) spends 4G's change, and six blocks pass. Then 1G sends
    400 sats of dust, beside 3000 unattributed and 2500 voided by two
    scripts, three blocks before the tip. 2G's 1500 waits in the mempool.
    """

    doc: ClassVar[JsonObject]
    rows: ClassVar[list[ledger.PatronageOutput]]
    tip: ClassVar[int]

    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = json.loads(VECTORS.read_text(encoding="utf-8"))
        cls.rows = ledger.outputs(cls.doc["address"], read(cls.doc["txs"]))
        cls.tip = cls.doc["tip"]

    def row(self, patron: str, sats: int) -> ledger.PatronageOutput:
        return next(r for r in self.rows if r.patron == patron and r.sats == sats)

    def test_depth_and_state(self) -> None:
        dust = self.row(PATRON_A, 400)
        self.assertEqual(dust.depth(self.tip), 3)
        self.assertEqual(dust.state(self.tip), ledger.CONFIRMING)
        self.assertEqual(self.row(PATRON_F, 2000).state(self.tip), ledger.FINAL)
        assert dust.height is not None
        self.assertEqual(dust.depth(dust.height - 10), 1)
        self.assertEqual(dust.depth(None), 1)
        waiting = self.row(PATRON_B, 1500)
        self.assertEqual((waiting.depth(self.tip), waiting.state(self.tip)), (0, "unconfirmed"))
        self.assertEqual(
            [ledger.state(d) for d in (0, 1, 5, 6, 7)],
            ["unconfirmed", "confirming", "confirming", "final", "final"],
        )

    def test_rows_carry_funders_and_block_hash(self) -> None:
        row = self.row(PATRON_C, 7000)
        self.assertEqual(row.block_hash, self.doc["payments"][2]["block"])
        self.assertEqual(len(row.funders), 1)
        self.assertIsNone(self.row(PATRON_B, 1500).block_hash)


class Canonical(unittest.TestCase):
    SIGNET = Path(__file__).resolve().parent.parent / "fixtures" / "signet"
    ADDRESS = "tb1qcdgmq9fs3lzukvref3z7v0qd2tpu5l9xat8xxm"

    def test_an_uppercase_bech32_address_matches_the_lowercase_outputs(self) -> None:
        txs = json.loads((self.SIGNET / "address_txs_chain.json").read_text())
        lower = sum(row.sats for row in ledger.outputs(self.ADDRESS, read(txs)))
        upper = sum(row.sats for row in ledger.outputs(self.ADDRESS.upper(), read(txs)))
        self.assertGreater(lower, 0)
        self.assertEqual(upper, lower)

    def test_mixed_case_stays_as_typed(self) -> None:
        # Base58 is case sensitive: a lowercase letter keeps every letter as typed.
        address, txs = load("one_fuzz_output")
        mixed = address[:4] + address[4:].upper()
        self.assertEqual(ledger.canonical("1BvBMSEYstWetq"), "1BvBMSEYstWetq")
        self.assertEqual(ledger.outputs(mixed, read(txs)), [])

    def test_canonical_lowers_only_an_all_uppercase_address(self) -> None:
        self.assertEqual(ledger.canonical("TB1QABC"), "tb1qabc")
        self.assertEqual(ledger.canonical("tb1qabc"), "tb1qabc")
        self.assertEqual(ledger.canonical("3J98T1"), "3j98t1")


if __name__ == "__main__":
    unittest.main()
