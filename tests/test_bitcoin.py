"""The typed chain model, loudpi.fuzz.bitcoin, and its reading into loudpi.fuzz.model.

A chain client hands these classes on, never the server's JSON, and
loudpi.fuzz.model reads a Tx into its Transaction without the network.
"""

import unittest

from loudpi.fuzz.bitcoin import Confirmation, Tx, TxInput, TxOutput
from loudpi.fuzz.model import chain
from loudpi.fuzz.model.values import RefusedError

PAID = TxOutput("0014" + "11" * 20, "bcrt1qpaid", 600)
SPENT = TxOutput("0014" + "22" * 20, "bcrt1qfunder", 1000)


def txid(n: int) -> str:
    return f"{n:064x}"


class Read(unittest.TestCase):
    def test_a_tx_becomes_the_models_transaction(self) -> None:
        tx = Tx(
            txid(1),
            (TxInput((txid(2), 0), SPENT), TxInput((txid(3), 1), SPENT)),
            (PAID, TxOutput("6a", None, 0)),
            Confirmation(7, None, None),
        )
        read = chain.read(tx)
        self.assertEqual(read.txid, txid(1))
        self.assertEqual(
            [(o.script.hex(), o.sats) for o in read.outputs],
            [("0014" + "11" * 20, 600), ("6a", 0)],
        )
        spent = [(o.script.hex(), o.sats) for o in read.spends]
        self.assertEqual(spent, [("0014" + "22" * 20, 1000)] * 2)

    def test_a_coinbase_input_spends_nothing(self) -> None:
        tx = Tx(txid(1), (TxInput(None, None),), (PAID,), None)
        self.assertEqual(chain.read(tx).spends, ())

    def test_an_input_without_the_output_it_spends_is_refused(self) -> None:
        # A patronage's net takes off what a transaction spends from an address, so it
        # needs every spent output.
        tx = Tx(txid(1), (TxInput((txid(2), 0), None),), (PAID,), None)
        with self.assertRaises(RefusedError):
            chain.read(tx)

    def test_a_script_that_is_not_hex_is_refused(self) -> None:
        tx = Tx(txid(1), (), (TxOutput("zz", None, 1),), None)
        with self.assertRaises(RefusedError):
            chain.read(tx)


class Transactions(unittest.TestCase):
    def test_funding_leaves_out_a_coinbase_input(self) -> None:
        tx = Tx(txid(1), (TxInput(None, None), TxInput((txid(2), 4), SPENT)), (), None)
        self.assertEqual(tx.funding, ((txid(2), 4),))

    def test_funders_name_each_spent_address_once_in_input_order(self) -> None:
        other = TxOutput("51", "bcrt1qother", 5)
        no_address = TxOutput("51", None, 5)
        inputs = tuple(
            TxInput((txid(n), 0), spent)
            for n, spent in enumerate((SPENT, other, SPENT, no_address, None), start=2)
        )
        tx = Tx(txid(1), inputs, (), None)
        self.assertEqual(tx.funders, ("bcrt1qfunder", "bcrt1qother"))

    def test_height_and_time_are_the_confirmations(self) -> None:
        mined = Tx(txid(1), (), (), Confirmation(9, "ab" * 32, 1700))
        waiting = Tx(txid(2), (), (), None)
        self.assertEqual((mined.confirmed, mined.height, mined.time), (True, 9, 1700))
        self.assertEqual((waiting.confirmed, waiting.height, waiting.time), (False, None, None))


if __name__ == "__main__":
    unittest.main()
