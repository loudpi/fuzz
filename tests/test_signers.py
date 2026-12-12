"""The Signer and Wallet adapters: they sign what the
library verifies, and their key never shows. Every key here is a throwaway
made for the run: the test process's own, gone at exit."""

import ast
import copy
import pickle
import secrets
import traceback
import unittest
from pathlib import Path

from nostr_sdk import EncryptedSecretKey, Keys, KeySecurity

from loudpi.fuzz import drafts, psbt, wire
from loudpi.fuzz.events.nip01 import problem
from loudpi.fuzz.model import bip322
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    FileHash,
    Key,
    RefusedError,
    Sats,
    Seconds,
    Txid,
    address_text,
    script_type,
)
from loudpi.fuzz.signers import NsecSigner
from loudpi.fuzz.wallets import WifWallet

from .test_keys import base58check

SRC = Path(__file__).resolve().parent.parent / "src" / "loudpi" / "fuzz"
FILE = FileHash("c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf")
PATRON = Key("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


def shown(holder: object) -> list[str]:
    return [repr(holder), str(holder), format(holder), f"{holder!r}"]


class Nsec(unittest.TestCase):
    def setUp(self) -> None:
        self.keys = Keys.generate()
        self.nsec = self.keys.secret_key().to_bech32()
        self.hex = self.keys.secret_key().to_hex()
        self.signer = NsecSigner(self.nsec)

    def test_it_signs_what_the_library_verifies(self) -> None:
        signed = self.signer.sign(drafts.publication(FILE).unsigned(self.signer.key, Seconds(1)))
        self.assertIsNone(problem(signed))
        self.assertEqual(signed["pubkey"], self.keys.public_key().to_hex())
        self.assertEqual(self.signer.key, self.keys.public_key().to_hex())

    def test_a_secret_in_hex_is_taken_too(self) -> None:
        self.assertEqual(NsecSigner(self.hex).key, self.signer.key)

    def test_an_ncryptsec_decrypts_with_its_password_alone(self) -> None:
        text = EncryptedSecretKey(self.keys.secret_key(), "pw", 1, KeySecurity.UNKNOWN).to_bech32()
        self.assertEqual(NsecSigner.from_ncryptsec(text, "pw").key, self.signer.key)
        with self.assertRaises(RefusedError) as caught:
            NsecSigner.from_ncryptsec(text, "wrong")
        self.assertNotIn(text, "".join(traceback.format_exception(caught.exception)))

    def test_the_key_never_shows(self) -> None:
        for text in shown(self.signer):
            for secret in (self.nsec, self.hex):
                self.assertNotIn(secret, text)
            self.assertIn(self.signer.key, text)

    def test_copy_gives_the_same_signer_and_pickle_refuses(self) -> None:
        self.assertIs(copy.copy(self.signer), self.signer)
        self.assertIs(copy.deepcopy(self.signer), self.signer)
        with self.assertRaises(TypeError):
            pickle.dumps(self.signer)

    def test_a_bad_secret_is_refused_without_echoing_it(self) -> None:
        for given in (self.nsec[:-1], "nsec1zzz", self.hex[:-2]):
            with self.subTest(given=given[:8]), self.assertRaises(RefusedError) as caught:
                NsecSigner(given)
            self.assertNotIn(given, "".join(traceback.format_exception(caught.exception)))


def wif() -> str:
    """A throwaway WIF key of the test networks, compressed."""
    return base58check(b"\xef" + secrets.token_bytes(32) + b"\x01")


class Wif(unittest.TestCase):
    def test_each_kind_of_address_signs_a_bip322_message_that_verifies(self) -> None:
        for kind in ("p2wpkh", "p2tr"):
            with self.subTest(kind=kind):
                wallet = WifWallet(wif(), "regtest", script=kind)
                self.assertEqual(script_type(wallet.bitcoin_address), kind)
                message = b"Fuzz: " + PATRON.encode()
                signature = wallet.sign_message(message)
                self.assertTrue(bip322.signs_bitcoin(wallet.bitcoin_address, message, signature))
                self.assertFalse(bip322.signs_bitcoin(wallet.bitcoin_address, b"other", signature))

    def test_an_address_record_drafted_with_its_signature_reads(self) -> None:
        wallet = WifWallet(wif(), "regtest")
        signer = NsecSigner(Keys.generate().secret_key().to_hex())
        text = address_text(wallet.bitcoin_address, "regtest")
        signature = wallet.sign_message(b"Fuzz: " + signer.key.encode())
        signed = signer.sign(
            drafts.address_record(text, signature, "regtest").unsigned(signer.key, Seconds(1))
        )
        from loudpi.fuzz.model.events import AddressRecord, event

        found = event(signed, "regtest")
        self.assertIsInstance(found, AddressRecord)

    def test_it_signs_a_plan_whose_txid_was_known_before(self) -> None:
        for kind in ("p2wpkh", "p2tr"):
            with self.subTest(kind=kind):
                wallet = WifWallet(wif(), "regtest", script=kind)
                spender = psbt.Spender(wallet.bitcoin_address)
                previous = wire.RawTransaction(
                    2,
                    (wire.RawInput(Txid("11" * 32), 0, b"", 0xFFFFFFFF),),
                    (wire.Output(bytes(wallet.bitcoin_address), Sats(50_000)),),
                    0,
                )
                coin = psbt.Coin(previous.txid, 0, Sats(50_000), spender)
                pay = BitcoinAddress(bytes.fromhex("0014" + "22" * 20))
                planned = psbt.plan(PATRON, [(pay, 20_000)], [coin], spender, 2, 100)
                signed = wallet.sign_psbt(psbt.psbt(planned, {previous.txid: previous.raw}))
                from loudpi.fuzz.client import extracted

                raw = extracted(signed)
                self.assertEqual(wire.read(raw).txid, planned.txid)

    def test_a_psbt_with_no_input_of_its_own_is_refused(self) -> None:
        ours, theirs = WifWallet(wif(), "regtest"), WifWallet(wif(), "regtest")
        spender = psbt.Spender(theirs.bitcoin_address)
        previous = wire.RawTransaction(
            2,
            (wire.RawInput(Txid("11" * 32), 0, b"", 0xFFFFFFFF),),
            (wire.Output(bytes(theirs.bitcoin_address), Sats(50_000)),),
            0,
        )
        coin = psbt.Coin(previous.txid, 0, Sats(50_000), spender)
        pay = BitcoinAddress(bytes.fromhex("0014" + "22" * 20))
        planned = psbt.plan(PATRON, [(pay, 20_000)], [coin], spender, 2, 100)
        unsigned = psbt.psbt(planned, {previous.txid: previous.raw})
        with self.assertRaises(RefusedError):
            ours.sign_psbt(unsigned)

    def test_a_segwit_v0_input_without_its_previous_transaction_is_refused(self) -> None:
        # A v0 signature commits to its own input's amount alone, so a PSBT
        # could lie about the others' and so about the fee: the previous
        # transaction is asked. BIP-322's to_sign has none, and is signed
        # through sign_message only.
        from loudpi.fuzz.wallets import to_sign

        wallet = WifWallet(wif(), "regtest")
        with self.assertRaises(RefusedError):
            wallet.sign_psbt(to_sign(wallet.bitcoin_address, b"m"))
        taproot = WifWallet(wif(), "regtest", script="p2tr")
        self.assertTrue(taproot.sign_psbt(to_sign(taproot.bitcoin_address, b"m")))

    def test_a_previous_transaction_that_is_not_the_inputs_is_refused(self) -> None:
        # A PSBT made elsewhere: the previous transaction it carries pays the
        # same script and amount but is another transaction, so its txid is
        # not the one the input spends, and the amount it vouches for proves
        # nothing.
        wallet = WifWallet(wif(), "regtest")
        spender = psbt.Spender(wallet.bitcoin_address)
        output = (wire.Output(bytes(wallet.bitcoin_address), Sats(50_000)),)
        spent = wire.RawTransaction(
            2, (wire.RawInput(Txid("11" * 32), 0, b"", 0xFFFFFFFF),), output, 0
        )
        other = wire.RawTransaction(
            2, (wire.RawInput(Txid("22" * 32), 0, b"", 0xFFFFFFFF),), output, 0
        )
        coin = psbt.Coin(spent.txid, 0, Sats(50_000), spender)
        pay = BitcoinAddress(bytes.fromhex("0014" + "22" * 20))
        planned = psbt.plan(PATRON, [(pay, 20_000)], [coin], spender, 2, 100)
        made = psbt.psbt(planned, {spent.txid: spent.raw})
        self.assertEqual(made.count(spent.raw), 1)
        forged = made.replace(spent.raw, other.raw)
        with self.assertRaises(RefusedError) as caught:
            wallet.sign_psbt(forged)
        # The library's own check, not only bdkpython's.
        self.assertIn("not the transaction it spends", str(caught.exception))
        self.assertTrue(wallet.sign_psbt(made))

    def test_an_unsigned_psbt_does_not_extract(self) -> None:
        from loudpi.fuzz.client import extracted

        wallet = WifWallet(wif(), "regtest")
        spender = psbt.Spender(wallet.bitcoin_address)
        previous = wire.RawTransaction(
            2,
            (wire.RawInput(Txid("11" * 32), 0, b"", 0xFFFFFFFF),),
            (wire.Output(bytes(wallet.bitcoin_address), Sats(50_000)),),
            0,
        )
        coin = psbt.Coin(previous.txid, 0, Sats(50_000), spender)
        pay = BitcoinAddress(bytes.fromhex("0014" + "22" * 20))
        planned = psbt.plan(PATRON, [(pay, 20_000)], [coin], spender, 2, 100)
        unsigned = psbt.psbt(planned, {previous.txid: previous.raw})
        with self.assertRaises(RefusedError):
            extracted(unsigned)
        self.assertEqual(wire.read(extracted(wallet.sign_psbt(unsigned))).txid, planned.txid)

    def test_the_key_never_shows_and_pickle_refuses(self) -> None:
        given = wif()
        wallet = WifWallet(given, "regtest")
        for text in shown(wallet):
            self.assertNotIn(given, text)
        self.assertIs(copy.deepcopy(wallet), wallet)
        with self.assertRaises(TypeError):
            pickle.dumps(wallet)

    def test_a_key_of_another_network_or_no_key_is_refused_without_echo(self) -> None:
        given = wif()
        for text, chain in ((given, "main"), (given[:-1], "regtest"), ("nsec1zzz", "regtest")):
            with self.subTest(chain=chain):
                with self.assertRaises(RefusedError) as caught:
                    WifWallet(text, "main" if chain == "main" else "regtest")
                self.assertNotIn(text, "".join(traceback.format_exception(caught.exception)))


class Bunker(unittest.TestCase):
    KEY = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

    def test_a_relay_the_guard_refuses_is_refused_before_any_connect(self) -> None:
        from loudpi.fuzz.signers import BunkerSigner

        for relay in ("ws://127.0.0.1:1", "ws://10.0.0.1", "wss://192.168.1.1", "http://x.example"):
            uri = f"bunker://{self.KEY}?relay={relay}&secret=s3cret"
            with self.subTest(relay=relay), self.assertRaises(RefusedError) as caught:
                BunkerSigner(uri, timeout=2.0)
            self.assertNotIn("s3cret", "".join(traceback.format_exception(caught.exception)))


class WhereKeysLive(unittest.TestCase):
    """Only signers.py and wallets.py import the classes of the wheels that
    hold or reach a secret, and they read no environment and write no file."""

    SECRET_NAMES = {
        "nostr_sdk": {"Keys", "SecretKey", "EncryptedSecretKey", "NostrConnect"},
        "bdkpython": {"Wallet", "Descriptor", "DescriptorSecretKey", "Mnemonic"},
    }

    def test_only_the_adapters_import_a_secret(self) -> None:
        allowed = {SRC / "signers.py", SRC / "wallets.py"}
        for path in sorted(SRC.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            found = [
                f"{node.value.id}.{node.attr}"
                for node in ast.walk(tree)
                if isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.attr in self.SECRET_NAMES.get(node.value.id, set())
            ] + [
                f"{node.module}.{alias.name}"
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
                for alias in node.names
                if alias.name in self.SECRET_NAMES.get(node.module or "", set())
            ]
            with self.subTest(file=path.name):
                if path not in allowed:
                    self.assertEqual(found, [])

    def test_the_adapters_read_no_environment_and_write_no_file(self) -> None:
        for name in ("signers.py", "wallets.py"):
            text = (SRC / name).read_text(encoding="utf-8")
            with self.subTest(file=name):
                self.assertNotIn("environ", text)
                self.assertNotIn("open(", text)
                self.assertNotIn("logging", text)


if __name__ == "__main__":
    unittest.main()
