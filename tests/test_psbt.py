"""Unsigned PSBTs from public UTXOs, on bodies recorded on regtest and signet.

fixtures/payments holds, for a P2WPKH, a P2TR and a P2SH-P2WPKH address of
one wallet, Esplora's /address/:a/utxo body and the raw hex of each coin's
transaction, and psbt.json: the PSBT psbt.plan() and psbt.psbt() wrote from them at 2
sat/vB, with what Bitcoin Core's decodepsbt, analyzepsbt, walletprocesspsbt
and testmempoolaccept said of it. Here the builder must give the same bytes
from the same bodies, and the recorded answers hold.
"""

import base64
import hashlib
import json
import unittest
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import bip340, psbt, wire
from loudpi.fuzz.adapters import esplora
from loudpi.fuzz.bitcoin import TxOutput, Unspent
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    Key,
    RefusedError,
    Sats,
    Txid,
    bitcoin_address,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
FOLDER = FIXTURES / "payments"
META = json.loads((FOLDER / "index.json").read_text())
BUILT = json.loads((FOLDER / "psbt.json").read_text())
SPENDERS = META["spenders"]
ADDRESSES = META["addresses"]
PATRON = META["patron"]
LINES = [
    (bitcoin_address(ADDRESSES[letter], "regtest"), sats) for letter, sats in META["lines"].items()
]
A = bitcoin_address(ADDRESSES["A"], "regtest")
SCRIPT = bytes.fromhex(fuzz.encode(PATRON))
PATRON_KEY = Key(PATRON)
SIGNET = FIXTURES / "signet"
SIGNET_TX = "c3d13c47d0836a959849dc8454c97bb9b34457d7e789bff1481bdd1c77fd9346"

# The test vectors of the RIPEMD-160 page of Bosselaers, Dobbertin and Preneel.
RIPEMD = {
    b"": "9c1185a5c5e9fc54612808977ee8f548b2258d31",
    b"a": "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe",
    b"abc": "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
    b"message digest": "5d0689ef49d2fae572b881b123a85ffa21595f36",
    b"abcdefghijklmnopqrstuvwxyz": "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
    b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq": (
        "12a053384a9c0c88e405a06c27dcf49ada62eb2b"
    ),
    b"1234567890" * 8: "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
    b"a" * 1_000_000: "52783243c1697bdbe16d37f97f68f08325dc1528",
}


def body(name: str) -> str:
    return (FOLDER / "esplora" / name).read_text()


def utxos(kind: str) -> list[Unspent]:
    return esplora.parse_utxos("esplora.example", body(f"utxo-{kind}.json").encode())


def previous(*kinds: str) -> dict[Txid, bytes]:
    """The raw transaction of each coin of kinds, by txid."""
    return {
        Txid(u.txid): bytes.fromhex(body(f"tx-{u.txid}.txt").strip())
        for kind in kinds
        for u in utxos(kind)
    }


def address_of(kind: str) -> BitcoinAddress:
    return bitcoin_address(SPENDERS[kind]["address"], "regtest")


def spender(kind: str, keyed: bool = True) -> psbt.Spender:
    """The spender of kind's address, with its wallet's key or with none."""
    key = bytes.fromhex(SPENDERS[kind]["pubkey"]) if keyed else b""
    return psbt.Spender(address_of(kind), key)


@dataclass(frozen=True)
class Built:
    """A plan, its outputs left in order, and the PSBT written from it."""

    plan: psbt.TransactionPlan
    psbt: bytes

    @property
    def base64(self) -> str:
        return base64.b64encode(self.psbt).decode()


def build(
    paying: psbt.Spender,
    held: Sequence[psbt.Coin],
    lines: Sequence[tuple[BitcoinAddress, int]],
    known: Mapping[Txid, bytes],
    rate: int,
    cap: int,
) -> Built:
    """The plan in PATRON's name, outputs untouched, and its PSBT."""
    planned = psbt.plan(PATRON_KEY, lines, held, paying, rate, cap, "untouched")
    return Built(planned, psbt.psbt(planned, known))


def needs(
    paying: psbt.Spender, held: Sequence[psbt.Coin], lines: Sequence[tuple[BitcoinAddress, int]]
) -> set[Txid]:
    """The txids whose raw transaction the PSBT of the plan at 2 sat/vB needs."""
    return set(psbt.plan(PATRON_KEY, lines, held, paying, 2, 100, "untouched").needs)


def plan(kind: str, rate: int = 2) -> Built:
    paying = spender(kind)
    coins = psbt.coins(utxos(kind), paying)
    return build(paying, coins, LINES, previous(kind), rate, 100)


class Ripemd(unittest.TestCase):
    def test_the_published_vectors(self) -> None:
        for message, digest in RIPEMD.items():
            with self.subTest(size=len(message)):
                self.assertEqual(wire.ripemd160(message).hex(), digest)

    def test_hash160_of_each_recorded_key_is_its_address_program(self) -> None:
        key = bytes.fromhex(SPENDERS["p2wpkh"]["pubkey"])
        self.assertEqual(wire.hash160(key), address_of("p2wpkh")[2:])


class Transactions(unittest.TestCase):
    def test_a_signet_transaction_hashes_to_its_txid(self) -> None:
        raw = bytes.fromhex((SIGNET / "tx_hex.txt").read_text().strip())
        tx = wire.read(raw)
        self.assertEqual(tx.txid, SIGNET_TX)
        served = json.loads((SIGNET / "tx.json").read_text())
        self.assertEqual([o.sats for o in tx.outputs], [o["value"] for o in served["vout"]])
        self.assertEqual(
            [o.script.hex() for o in tx.outputs], [o["scriptpubkey"] for o in served["vout"]]
        )

    def test_every_recorded_coin_transaction_hashes_to_its_name(self) -> None:
        for path in sorted((FOLDER / "esplora").glob("tx-*.txt")):
            with self.subTest(path.name):
                tx = wire.read(bytes.fromhex(path.read_text().strip()))
                self.assertEqual(tx.txid, path.stem.removeprefix("tx-"))

    def test_trailing_or_missing_bytes_are_refused(self) -> None:
        raw = bytes.fromhex((SIGNET / "tx_hex.txt").read_text().strip())
        for broken in (raw + b"\x00", raw[:-1], b"\x02\x00\x00\x00"):
            with self.subTest(size=len(broken)), self.assertRaises(RefusedError):
                wire.read(broken)


class Scripts(unittest.TestCase):
    def test_each_address_type_gives_its_script(self) -> None:
        self.assertTrue(address_of("p2wpkh").startswith(b"\x00\x14"))
        self.assertTrue(address_of("p2tr").startswith(b"\x51\x20"))
        p2sh = address_of("p2sh-p2wpkh")
        self.assertEqual((p2sh[:2], p2sh[-1:], len(p2sh)), (b"\xa9\x14", b"\x87", 23))

    def test_the_signet_payment_script_matches_esplora(self) -> None:
        served = json.loads((SIGNET / "tx.json").read_text())["vout"][1]
        script = bitcoin_address(served["scriptpubkey_address"], "signet")
        self.assertEqual(script.hex(), served["scriptpubkey"])

    def test_dust_limits_by_address_type(self) -> None:
        self.assertEqual(psbt.dust_of(address_of("p2wpkh")), 294)
        self.assertEqual(psbt.dust_of(address_of("p2tr")), 330)
        self.assertEqual(psbt.dust_of(address_of("p2sh-p2wpkh")), 540)


class Spenders(unittest.TestCase):
    def test_the_taproot_tweak_of_the_internal_key_is_the_address(self) -> None:
        self.assertEqual(spender("p2tr").internal.hex(), SPENDERS["p2tr"]["pubkey"])

    def test_a_p2sh_spender_needs_its_key_and_gets_its_redeem_script(self) -> None:
        with self.assertRaisesRegex(RefusedError, "compressed public key"):
            spender("p2sh-p2wpkh", keyed=False)
        found = spender("p2sh-p2wpkh")
        self.assertEqual(found.input_type, psbt.P2SH_P2WPKH)
        self.assertEqual(found.redeem[:2], b"\x00\x14")

    def test_another_key_is_refused_for_every_type(self) -> None:
        other = bytes.fromhex(SPENDERS["p2wpkh"]["pubkey"])
        for kind in ("p2tr", "p2sh-p2wpkh"):
            with self.subTest(kind), self.assertRaises(RefusedError):
                psbt.Spender(address_of(kind), other)
        with self.assertRaises(RefusedError):
            psbt.Spender(address_of("p2wpkh"), bytes.fromhex(SPENDERS["p2sh-p2wpkh"]["pubkey"]))

    def test_a_p2wpkh_or_p2tr_spender_may_give_no_key(self) -> None:
        for kind in ("p2wpkh", "p2tr"):
            with self.subTest(kind):
                self.assertEqual(spender(kind, keyed=False).input_type, kind)

    def test_a_p2wsh_address_is_no_spender(self) -> None:
        address = BitcoinAddress(b"\x00\x20" + hashlib.sha256(b"\x51").digest())
        with self.assertRaisesRegex(RefusedError, "not p2wsh"):
            psbt.Spender(address)

    def test_a_script_that_is_no_address_is_no_spender(self) -> None:
        with self.assertRaises(RefusedError):
            psbt.Spender(BitcoinAddress(SCRIPT))


# 4 bytes of fingerprint, then m/84'/1'/0'/0/5 as BIP-174 writes each number.
ORIGIN = bytes.fromhex("73c5da0a5400008001000080000000800000000005000000")


class KeyOrigins(unittest.TestCase):
    def built(self, kind: str) -> tuple[psbt.Spender, bytes]:
        origin = psbt.key_origin("73c5da0a", "m/84'/1h/0'/0/5")
        paying = replace(spender(kind), origin=origin)
        coins = psbt.coins(utxos(kind), paying)
        return paying, build(paying, coins, LINES, previous(kind), 2, 100).psbt

    def test_a_segwit_v0_input_names_the_path_of_its_key(self) -> None:
        for kind in ("p2wpkh", "p2sh-p2wpkh"):
            with self.subTest(kind):
                paying, written = self.built(kind)
                # A key of 34 bytes, type 0x06 and the key; a value of 24.
                self.assertIn(b"\x22\x06" + paying.public_key + b"\x18" + ORIGIN, written)

    def test_a_taproot_input_names_the_path_of_its_internal_key(self) -> None:
        paying, written = self.built("p2tr")
        # Type 0x16 and the x-only key; no leaf hashes, then the origin.
        self.assertIn(b"\x21\x16" + paying.internal + b"\x19\x00" + ORIGIN, written)

    def test_a_path_without_its_public_key_is_refused(self) -> None:
        origin = psbt.key_origin("73c5da0a", "m/84'/1'/0'/0/5")
        for kind in ("p2wpkh", "p2tr"):
            with self.subTest(kind), self.assertRaisesRegex(RefusedError, "public key"):
                psbt.Spender(address_of(kind), origin=origin)

    def test_text_that_is_no_key_origin_is_refused(self) -> None:
        for fingerprint, path in (
            ("73c5da", "m/84'"),
            ("73c5da0g", "m/84'"),
            ("73c5da0a", "84'/1'"),
            ("73c5da0a", "m/84x"),
            ("73c5da0a", "m/1''"),
            ("73c5da0a", "m//1"),
            ("73c5da0a", "m/2147483648"),
            ("73c5da0a", "m" + "/0" * 256),
        ):
            with self.subTest(path=path[:20]), self.assertRaises(RefusedError):
                psbt.key_origin(fingerprint, path)


class Coins(unittest.TestCase):
    def test_confirmed_coins_largest_first(self) -> None:
        coins = psbt.coins(utxos("p2wpkh"), spender("p2wpkh"))
        self.assertEqual([c.sats for c in coins], [50_000, 30_000, 20_000])

    def test_a_mempool_coin_is_left_out(self) -> None:
        held = utxos("p2wpkh")
        held[0] = replace(held[0], confirmation=None)
        self.assertEqual(len(psbt.coins(held, spender("p2wpkh"))), 2)

    def test_a_transaction_that_does_not_pay_the_coin_is_refused(self) -> None:
        paying = spender("p2wpkh")
        coins = psbt.coins(utxos("p2wpkh"), paying)
        other = next(iter(previous("p2tr").values()))
        swapped = {txid: other for txid in previous("p2wpkh")}
        with self.assertRaises(RefusedError):
            build(paying, coins, LINES, swapped, 2, 100)

    def test_an_output_that_does_not_pay_the_coin_is_refused(self) -> None:
        paying = spender("p2wpkh")
        [coin, *rest] = psbt.coins(utxos("p2wpkh"), paying)
        for wrong in (replace(coin, sats=Sats(coin.sats - 1)), replace(coin, vout=coin.vout + 9)):
            with self.subTest(coin=wrong), self.assertRaises(RefusedError):
                build(paying, [wrong, *rest], LINES, previous("p2wpkh"), 2, 100)

    def test_a_coin_of_more_sats_than_exist_is_refused(self) -> None:
        # A taproot coin has no previous transaction to check its value, and
        # one over eight bytes made build() raise struct.error.
        paying = spender("p2tr")
        for value in (psbt.MAX_SATS + 1, 10**30):
            held = utxos("p2tr")
            held[0] = replace(held[0], sats=value)
            with self.subTest(value=value), self.assertRaisesRegex(RefusedError, "sats for"):
                psbt.coins(held, paying)
        held = utxos("p2tr")
        held[0] = replace(held[0], sats=psbt.MAX_SATS)
        self.assertEqual(psbt.coins(held, paying)[0].sats, psbt.MAX_SATS)

    def test_build_needs_the_transaction_of_each_v0_coin(self) -> None:
        paying = spender("p2wpkh", keyed=False)
        coins = psbt.coins(utxos("p2wpkh"), paying)
        wanted = needs(paying, coins, LINES)
        self.assertEqual(wanted, {coins[0].txid})
        with self.assertRaisesRegex(RefusedError, "was not read"):
            build(paying, coins, LINES, {}, 2, 100)

    def test_taproot_needs_no_previous_transaction(self) -> None:
        paying = spender("p2tr")
        coins = psbt.coins(utxos("p2tr"), paying)
        self.assertEqual(needs(paying, coins, LINES), set())
        built = build(paying, coins, LINES, {}, 2, 100)
        self.assertEqual(built.base64, BUILT["p2tr"]["psbt"])


class Build(unittest.TestCase):
    def test_the_same_bodies_give_the_recorded_bytes(self) -> None:
        for kind in SPENDERS:
            with self.subTest(kind):
                self.assertEqual(plan(kind).base64, BUILT[kind]["psbt"])

    def test_core_signed_and_accepted_every_recorded_psbt(self) -> None:
        for kind, held in BUILT.items():
            with self.subTest(kind):
                self.assertTrue(held["complete"])
                self.assertTrue(held["accepted"][0]["allowed"])

    def test_the_fee_is_cores_and_the_estimate_never_under_the_signed_size(self) -> None:
        for kind, held in BUILT.items():
            with self.subTest(kind):
                built = plan(kind)
                self.assertEqual(built.plan.fee, round(float(held["decoded"]["fee"]) * 100_000_000))
                self.assertGreaterEqual(built.plan.vsize, held["signed_vsize"])
                self.assertEqual(built.plan.fee, 2 * built.plan.vsize)

    def test_outputs_pay_each_line_then_the_fuzz_output_then_change(self) -> None:
        built = plan("p2wpkh")
        decoded = psbt.decode(built.psbt)
        outputs = decoded.tx.outputs
        self.assertEqual(outputs, built.plan.outputs)
        self.assertEqual([(o.script, o.sats) for o in outputs[:2]], LINES)
        self.assertEqual(outputs[2].script, SCRIPT)
        self.assertEqual(outputs[2].sats, 0)
        self.assertEqual(outputs[3], wire.Output(built.plan.spender.script, built.plan.change))
        self.assertEqual(built.plan.paid, sum(sats for _, sats in LINES))
        self.assertEqual(
            sum(c.sats for c in built.plan.inputs), sum(o.sats for o in outputs) + built.plan.fee
        )
        self.assertEqual(
            fuzz.patron([TxOutput(o.script.hex(), None, o.sats) for o in outputs]), PATRON
        )

    def test_each_input_carries_what_its_type_needs(self) -> None:
        cases = {
            "p2wpkh": {psbt.IN_NON_WITNESS_UTXO, psbt.IN_WITNESS_UTXO},
            "p2sh-p2wpkh": {psbt.IN_NON_WITNESS_UTXO, psbt.IN_WITNESS_UTXO, psbt.IN_REDEEM_SCRIPT},
            "p2tr": {psbt.IN_WITNESS_UTXO, psbt.IN_TAP_INTERNAL_KEY},
        }
        for kind, fields in cases.items():
            with self.subTest(kind):
                decoded = psbt.decode(base64.b64decode(BUILT[kind]["psbt"]))
                self.assertEqual(set(decoded.inputs[0]), fields)
                core = BUILT[kind]["decoded"]["inputs"][0]
                self.assertIn("witness_utxo", core)
                self.assertEqual("non_witness_utxo" in core, kind != "p2tr")

    def test_change_under_dust_goes_to_the_fee(self) -> None:
        paying = spender("p2wpkh")
        coins = psbt.coins(utxos("p2wpkh"), paying)
        largest = coins[0].sats
        lines = [(A, largest - 2 * 200 - 100)]
        built = build(paying, coins, lines, previous("p2wpkh"), 2, 100)
        self.assertEqual(built.plan.change, 0)
        self.assertEqual(len(built.plan.outputs), 2)
        self.assertEqual(len(built.plan.inputs), 1)
        self.assertEqual(built.plan.fee, largest - lines[0][1])

    def test_short_coins_say_what_they_hold(self) -> None:
        paying = spender("p2wpkh")
        coins = psbt.coins(utxos("p2wpkh"), paying)
        with self.assertRaises(psbt.InsufficientFundsError) as caught:
            build(paying, coins, [(A, 200_000)], previous("p2wpkh"), 2, 100)
        self.assertEqual(caught.exception.held, 100_000)

    def test_rates_over_the_cap_and_dust_outputs_are_refused(self) -> None:
        paying = spender("p2wpkh")
        coins = psbt.coins(utxos("p2wpkh"), paying)
        held = previous("p2wpkh")
        with self.assertRaisesRegex(RefusedError, "cap of 10"):
            build(paying, coins, LINES, held, 11, 10)
        with self.assertRaisesRegex(RefusedError, "dust limit"):
            build(paying, coins, [(A, 293)], held, 2, 100)
        with self.assertRaisesRegex(RefusedError, "whole sat/vB"):
            build(paying, coins, LINES, held, 0, 100)


def pooled(*kinds: str) -> tuple[list[psbt.Spender], list[psbt.Coin]]:
    """The spenders of kinds and their coins as one pool, largest first."""
    spenders, held = [], []
    for kind in kinds:
        paying = spender(kind)
        spenders.append(paying)
        held += psbt.coins(utxos(kind), paying)
    return spenders, psbt.ordered(held)


ALL = previous("p2wpkh", "p2tr", "p2sh-p2wpkh")


class CoinOrder(unittest.TestCase):
    def test_plan_takes_the_largest_coin_first_whatever_the_order_given(self) -> None:
        paying = spender("p2wpkh")
        small = psbt.Coin(Txid("aa" * 32), 0, Sats(30_000), paying)
        large = psbt.Coin(Txid("bb" * 32), 0, Sats(90_000), paying)
        pay = BitcoinAddress(bytes.fromhex("0014" + "22" * 20))
        for held in ([small, large], [large, small]):
            planned = psbt.plan(PATRON_KEY, [(pay, 20_000)], held, paying, 2, 100)
            self.assertEqual(planned.inputs, (large,))


class SeveralAddresses(unittest.TestCase):
    """A PSBT may draw confirmed coins from several paying addresses."""

    def test_the_coins_of_three_types_fund_one_payment(self) -> None:
        spenders, held = pooled("p2wpkh", "p2tr", "p2sh-p2wpkh")
        lines = [(A, 205_000)]
        built = build(spenders[0], held, lines, ALL, 2, 100)
        self.assertEqual(
            {p.input_type for p in built.plan.spenders}, {psbt.P2WPKH, psbt.P2TR, psbt.P2SH_P2WPKH}
        )
        self.assertEqual(len(built.plan.inputs), 7)
        decoded = psbt.decode(built.psbt)
        for index, coin in enumerate(built.plan.inputs):
            with self.subTest(index=index, kind=coin.spender.input_type):
                fields = set(decoded.inputs[index])
                self.assertEqual(
                    psbt.IN_REDEEM_SCRIPT in fields, coin.spender.input_type == psbt.P2SH_P2WPKH
                )
                self.assertEqual(
                    psbt.IN_TAP_INTERNAL_KEY in fields, coin.spender.input_type == psbt.P2TR
                )
                witness = decoded.inputs[index][psbt.IN_WITNESS_UTXO]
                self.assertTrue(witness.endswith(coin.spender.script))
        kinds = [coin.spender.input_type for coin in built.plan.inputs]
        scripts = [o.script for o in built.plan.outputs]
        self.assertEqual(built.plan.vsize, psbt.vsize(kinds, scripts))
        self.assertEqual(built.plan.fee, 2 * built.plan.vsize)

    def test_change_goes_to_the_first_address_named(self) -> None:
        spenders, held = pooled("p2sh-p2wpkh", "p2wpkh")
        built = build(spenders[0], held, [(A, 120_000)], ALL, 2, 100)
        self.assertGreater(built.plan.change, 0)
        self.assertEqual(built.plan.outputs[-1].script, address_of("p2sh-p2wpkh"))
        self.assertEqual(built.plan.spender, spenders[0])

    def test_signing_names_each_address_and_its_inputs(self) -> None:
        spenders, held = pooled("p2wpkh", "p2tr")
        built = build(spenders[0], held, [(A, 115_000)], ALL, 2, 100)
        signing = built.plan.signing
        self.assertEqual(set(signing), {address_of("p2wpkh"), address_of("p2tr")})
        for address, indexes in signing.items():
            for index in indexes:
                self.assertEqual(built.plan.inputs[index].spender.address, address)

    def test_one_address_short_names_how_many_addresses_were_read(self) -> None:
        spenders, held = pooled("p2wpkh", "p2tr")
        with self.assertRaises(psbt.InsufficientFundsError) as caught:
            build(spenders[0], held, [(A, 500_000)], ALL, 2, 100)
        self.assertEqual(caught.exception.held, 120_000)
        self.assertIn("the 2 paying addresses hold 120,000 sats", str(caught.exception))

    def test_chosen_names_only_the_segwit_v0_coins_it_spends(self) -> None:
        kinds = ("p2tr", "p2wpkh")
        spenders, _ = pooled(*kinds)
        bare = psbt.ordered(
            c for kind, p in zip(kinds, spenders, strict=True) for c in psbt.coins(utxos(kind), p)
        )
        wanted = needs(spenders[0], bare, [(A, 60_000)])
        p2tr = {u.txid for u in utxos("p2tr")}
        self.assertTrue(wanted)
        self.assertFalse(set(wanted) & p2tr)


class FixedTxid(unittest.TestCase):
    """Every input is segwit, so the txid is fixed before the wallet signs."""

    def test_the_txid_is_the_one_core_signed(self) -> None:
        for kind, held in BUILT.items():
            with self.subTest(kind):
                self.assertEqual(plan(kind).plan.txid, held["accepted"][0]["txid"])

    def test_a_p2sh_input_puts_its_redeem_script_in_the_txid(self) -> None:
        built = plan("p2sh-p2wpkh")
        unsigned = psbt.decode(built.psbt).tx.txid
        self.assertNotEqual(built.plan.txid, unsigned)
        self.assertEqual(plan("p2wpkh").plan.txid, psbt.decode(plan("p2wpkh").psbt).tx.txid)


class OneFuzzOutput(unittest.TestCase):
    """A payment carries exactly one OP_RETURN, the Fuzz output, and it names a key."""

    def setUp(self) -> None:
        self.spender = spender("p2wpkh")
        self.coins = psbt.coins(utxos("p2wpkh"), self.spender)
        self.previous = previous("p2wpkh")

    def test_every_built_plan_has_one_output_starting_with_6a(self) -> None:
        for kind in BUILT:
            with self.subTest(kind):
                outputs = psbt.decode(plan(kind).psbt).tx.outputs
                data = [o.script for o in outputs if o.script[:1] == b"\x6a"]
                self.assertEqual(data, [SCRIPT])
                self.assertEqual(fuzz.decode(data[0].hex()), PATRON)

    def test_a_patron_key_that_names_no_point_is_refused(self) -> None:
        x = next(x for x in range(1, 100) if bip340.lift_x(x) is None)
        off_curve = Key(x.to_bytes(32, "big").hex())
        with self.assertRaisesRegex(RefusedError, "not a valid 32 byte x-only public key"):
            psbt.plan(off_curve, LINES, self.coins, self.spender, 2, 100)

    def test_a_payment_line_that_is_an_op_return_script_is_refused(self) -> None:
        # A payment is an address: a 6a script in its place is no address.
        for script in (b"\x6a\x0bhello world", SCRIPT):
            lines = [*LINES, (BitcoinAddress(script), 1000)]
            with self.subTest(script.hex()):
                with self.assertRaisesRegex(RefusedError, "is not an address"):
                    build(self.spender, self.coins, lines, self.previous, 2, 100)


class Ordering(unittest.TestCase):
    """plan() shuffles its outputs by default, as Core and BDK do, so the
    change does not show by its position; untouched leaves the
    payments in order, then the Fuzz output, then the change."""

    def setUp(self) -> None:
        self.spender = spender("p2wpkh")
        self.coins = psbt.coins(utxos("p2wpkh"), self.spender)

    def planned(self, ordering: psbt.Ordering) -> psbt.TransactionPlan:
        return psbt.plan(PATRON_KEY, LINES, self.coins, self.spender, 2, 100, ordering)

    def test_untouched_is_the_payments_the_fuzz_output_then_the_change(self) -> None:
        found = self.planned("untouched")
        self.assertEqual([(o.script, o.sats) for o in found.outputs[:2]], LINES)
        self.assertEqual(found.outputs[2], wire.Output(SCRIPT, Sats(0)))
        self.assertEqual(found.outputs[3], wire.Output(self.spender.script, found.change))

    def test_shuffled_outputs_are_the_same_outputs(self) -> None:
        untouched = self.planned("untouched")
        shuffled = self.planned("shuffle")
        self.assertEqual(sorted(shuffled.outputs, key=repr), sorted(untouched.outputs, key=repr))
        self.assertEqual((shuffled.fee, shuffled.change), (untouched.fee, untouched.change))

    def test_the_change_does_not_keep_one_position(self) -> None:
        # Four outputs: 64 plans all putting the change in one place has a
        # chance of 4 in 4**64.
        change = wire.Output(self.spender.script, self.planned("untouched").change)
        places = {
            psbt.plan(PATRON_KEY, LINES, self.coins, self.spender, 2, 100).outputs.index(change)
            for _ in range(64)
        }
        self.assertGreater(len(places), 1)


if __name__ == "__main__":
    unittest.main()
