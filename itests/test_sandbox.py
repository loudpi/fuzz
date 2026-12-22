"""testing.sandbox() through the adapters: one
sandbox for the module, bitcoind, the Esplora shim and nak on 127.0.0.1."""

import base64
import secrets
import subprocess
import unittest

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import drafts, psbt, wire
from loudpi.fuzz.adapters.relays import NostrRelays
from loudpi.fuzz.client import NoFileError, extracted
from loudpi.fuzz.model import bip322
from loudpi.fuzz.model.events import AddressRecord, event
from loudpi.fuzz.model.values import (
    FileHash,
    Key,
    RefusedError,
    Sats,
    Seconds,
    Txid,
    address_text,
    bitcoin_address,
)
from loudpi.fuzz.network import GENESIS
from loudpi.fuzz.ports import Filter, History, RelayAnswer, kept_up
from loudpi.fuzz.signers import BunkerSigner, NsecSigner
from loudpi.fuzz.testing import Sandbox, sandbox
from loudpi.fuzz.wallets import WifWallet
from tests.test_keys import base58check

BOXES: list[Sandbox] = []
NAME = Key("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
FUZZ_SCRIPT = bytes.fromhex("6a2446555a5a") + bytes.fromhex(NAME)


def setUpModule() -> None:
    context = sandbox()
    BOXES.append(context.__enter__())
    unittest.addModuleCleanup(context.__exit__, None, None, None)


def box() -> Sandbox:
    return BOXES[0]


def listeners(pid: int) -> list[str]:
    """The local addresses pid listens on, from ss."""
    lines = subprocess.run(
        ["ss", "-ltnpH"], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    return [line.split()[3] for line in lines if f"pid={pid}," in line]


def coin_of(txid: Txid, spender: psbt.Spender) -> tuple[psbt.Coin, bytes]:
    raw = bytes.fromhex(box().rpc.call("getrawtransaction", txid, 0))
    read = wire.read(raw)
    vout = next(n for n, o in enumerate(read.outputs) if o.script == bytes(spender.address))
    return psbt.Coin(txid, vout, Sats(read.outputs[vout].sats), spender), raw


class Chain(unittest.TestCase):
    def test_the_shim_serves_regtest(self) -> None:
        client = box().client()
        client.check_genesis(timeout=10.0)
        self.assertEqual(client.chain_server.genesis(10.0), GENESIS["regtest"])

    def test_the_esplora_adapter_reads_a_payment_and_its_block(self) -> None:
        payer, payee = box().wallet(), box().wallet()
        txid = box().pay(payer, [(payee.address_text, Sats(25_000))], NAME)
        server = box().client().chain_server
        tip = server.tip(10.0)
        waiting = server.history(payee.bitcoin_address, tip, 10.0)
        self.assertIn((txid, None), [(t.transaction.txid, t.block) for t in waiting.transactions])
        block = box().mine()
        found = server.transaction(txid, 10.0)
        assert found is not None
        self.assertEqual(found.block, block)
        self.assertTrue(server.in_best_chain(block, 10.0))
        self.assertIn(FUZZ_SCRIPT, [o.script for o in found.transaction.outputs])

    def test_the_head_of_an_address_brings_its_kept_history_up_to_date(self) -> None:
        payer, payee = box().wallet(), box().wallet()
        first = box().pay(payer, [(payee.address_text, Sats(20_000))], NAME)
        block = box().mine()
        server = box().client().chain_server
        whole = server.head(payee.bitcoin_address, None, 10.0)
        self.assertEqual((whole.whole, whole.complete), (True, True))
        newest = whole.confirmed[0]
        height = box().rpc.call("getblockcount")
        self.assertEqual(
            (newest.transaction.txid, newest.block, newest.height), (first, block, height)
        )
        kept = kept_up(History((), True), whole)
        second = box().pay(payer, [(payee.address_text, Sats(20_000))], NAME)
        found = kept_up(kept, server.head(payee.bitcoin_address, kept, 10.0))
        self.assertEqual(
            [tx.transaction.txid for tx in found.transactions],
            [second, *(tx.transaction.txid for tx in kept.transactions)],
        )
        self.assertTrue(found.complete)
        self.assertEqual(
            server.history(payee.bitcoin_address, server.tip(10.0), 10.0).transactions,
            found.transactions,
        )

    def test_a_reorg_puts_a_payment_back_in_the_mempool(self) -> None:
        payer, payee = box().wallet(), box().wallet()
        txid = box().pay(payer, [(payee.address_text, Sats(10_000))], NAME)
        block = box().mine()
        box().reorg(1)
        self.assertIn(txid, box().rpc.call("getrawmempool"))
        self.assertFalse(box().client().chain_server.in_best_chain(block, 10.0))
        box().mine()

    def test_bitcoind_signs_the_librarys_psbt_and_takes_it(self) -> None:
        wallet = box().wallet()
        info = wallet.rpc.call("getaddressinfo", wallet.address_text)
        spender = psbt.Spender(wallet.bitcoin_address, bytes.fromhex(info["pubkey"]))
        funding = wallet.rpc.call("listunspent")[0]["txid"]
        coin, raw = coin_of(Txid(funding), spender)
        payee = box().wallet().bitcoin_address
        planned = psbt.plan(NAME, [(payee, 30_000)], [coin], spender, 2, 100)
        signed = wallet.sign_psbt(psbt.psbt(planned, {coin.txid: raw}))
        final = box().rpc.call("finalizepsbt", __import__("base64").b64encode(signed).decode())
        accepted = box().rpc.call("testmempoolaccept", [final["hex"]])[0]
        self.assertTrue(accepted["allowed"], accepted)
        outputs = wire.read(bytes.fromhex(final["hex"])).outputs
        returns = [o for o in outputs if o.script[:1] == b"\x6a"]
        self.assertEqual([(o.script, o.sats) for o in returns], [(FUZZ_SCRIPT, 0)])
        self.assertEqual(accepted["txid"], planned.txid)

    def test_bitcoind_reads_each_key_path_and_signs(self) -> None:
        wallet = box().wallet()
        for kind, field in (("bech32", "bip32_derivs"), ("bech32m", "taproot_bip32_derivs")):
            with self.subTest(kind):
                text = wallet.rpc.call("getnewaddress", "", kind)
                info = wallet.rpc.call("getaddressinfo", text)
                key = info["pubkey"] if kind == "bech32" else info["desc"].split("]")[1][:64]
                origin = psbt.key_origin(info["hdmasterfingerprint"], info["hdkeypath"])
                address = bitcoin_address(text, "regtest")
                spender = psbt.Spender(address, bytes.fromhex(key), origin)
                funding = Txid(box().miner.call("sendtoaddress", text, 0.001))
                box().mine()
                coin, raw = coin_of(funding, spender)
                payee = box().wallet().bitcoin_address
                planned = psbt.plan(NAME, [(payee, 20_000)], [coin], spender, 2, 100)
                written = psbt.psbt(planned, {coin.txid: raw})
                read = box().rpc.call("decodepsbt", base64.b64encode(written).decode())
                [named] = read["inputs"][0][field]
                self.assertEqual(named["pubkey"], key)
                self.assertEqual(
                    psbt.key_origin(named["master_fingerprint"], named["path"]), origin
                )
                signed = base64.b64encode(wallet.sign_psbt(written)).decode()
                final = box().rpc.call("finalizepsbt", signed)
                accepted = box().rpc.call("testmempoolaccept", [final["hex"]])[0]
                self.assertTrue(accepted["allowed"], accepted)

    def test_a_wif_wallet_signs_a_plan_that_broadcast_sends(self) -> None:
        wif = base58check(b"\xef" + secrets.token_bytes(32) + b"\x01")
        wallet = WifWallet(wif, "regtest")
        spender = psbt.Spender(wallet.bitcoin_address)
        text = address_text(wallet.bitcoin_address, "regtest")
        funding = Txid(box().miner.call("sendtoaddress", text, 0.001))
        box().mine()
        coin, raw = coin_of(funding, spender)
        payee = box().wallet().bitcoin_address
        planned = psbt.plan(NAME, [(payee, 20_000)], [coin], spender, 2, 100)
        signed = wallet.sign_psbt(psbt.psbt(planned, {coin.txid: raw}))
        self.assertEqual(wire.read(extracted(signed)).txid, planned.txid)
        txid = box().client().broadcast(signed, timeout=10.0)
        self.assertEqual(txid, planned.txid)
        self.assertIn(txid, box().rpc.call("getrawmempool"))


class Addresses(unittest.TestCase):
    def test_a_tb1_string_is_refused_on_regtest_and_an_m_string_taken(self) -> None:
        with self.assertRaises(RefusedError):
            bitcoin_address("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "regtest")
        legacy = box().miner.call("getnewaddress", "", "legacy")
        self.assertTrue(legacy.startswith(("m", "n")))
        bitcoin_address(legacy, "regtest")

    def test_the_core_wallet_signs_bip322_the_library_verifies(self) -> None:
        wallet, signer = box().wallet(), box().signer()
        message = b"Fuzz: " + signer.key.encode()
        signature = wallet.sign_message(message)
        self.assertTrue(bip322.signs_bitcoin(wallet.bitcoin_address, message, signature))
        record = drafts.address_record(wallet.address_text, signature, "regtest")
        signed = signer.sign(record.unsigned(signer.key, Seconds(1)))
        self.assertIsInstance(event(signed, "regtest"), AddressRecord)


class Relays(unittest.TestCase):
    FILE = FileHash("c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf")

    def test_the_relay_adapter_reads_what_the_nak_signer_sent(self) -> None:
        signer = box().signer()
        client = box().client()
        outcomes = client.publish(drafts.publication(self.FILE), signer, timeout=10.0).outcomes
        self.assertEqual([o.status for o in outcomes], ["accepted"])
        found = client.read(publishers=[signer.key], timeout=10.0)
        self.assertEqual([p.key for p in found.view.publications], [signer.key])

    def test_nsec_and_bunker_signers_publish_to_the_sandbox(self) -> None:
        client = box().client()
        for signer in (
            NsecSigner(secrets.token_hex(32)),
            BunkerSigner(box().bunker(), loopback=True),
        ):
            with self.subTest(signer=type(signer).__name__):
                outcomes = client.publish(
                    drafts.publication(self.FILE), signer, timeout=15.0
                ).outcomes
                self.assertEqual([o.status for o in outcomes], ["accepted"])

    def test_one_more_relay_is_its_own(self) -> None:
        self.assertNotEqual(box().relay(), box().relay_url)

    def test_a_restartable_relay_starts_again_on_its_port_with_the_events_given(self) -> None:
        signer = box().signer()
        signed = signer.sign(drafts.publication(self.FILE).unsigned(signer.key, Seconds(1)))
        relay = box().restartable([signed])
        relays = NostrRelays(loopback=True)
        wanted = [Filter(kinds=(fuzz.PUBLICATION_KIND,), authors=(signer.key,))]

        def read() -> RelayAnswer:
            return relays.query(wanted, [relay.url], outbox=(), timeout=5.0)

        self.assertEqual([e["id"] for e in read().events], [signed["id"]])
        relay.stop()
        self.assertEqual(read().missed, (relay.url,))
        relay.start()
        self.assertEqual((read().events, read().missed), ((), ()))
        with self.assertRaises(RefusedError):
            relay.start()
        relay.stop()


class Blossom(unittest.TestCase):
    def test_upload_download_delete(self) -> None:
        data = secrets.token_bytes(64)
        blobs, signer = box().client().blossom, box().signer()
        uploaded = blobs.upload(data, signer, timeout=10.0)
        self.assertEqual([o.status for o in uploaded.outcomes], ["accepted"])
        self.assertEqual(blobs.download(uploaded.file, timeout=10.0), data)
        self.assertEqual([o.status for o in blobs.delete(uploaded.file, signer)], ["accepted"])
        with self.assertRaises(NoFileError):
            blobs.download(uploaded.file, timeout=10.0)


class Loopback(unittest.TestCase):
    def test_every_listener_binds_loopback_only(self) -> None:
        seen = 0
        for child in box().children:
            if child.process.poll() is not None:
                continue
            with self.subTest(child=child.name):
                for local in listeners(child.pid):
                    seen += 1
                    host = local.rsplit(":", 1)[0]
                    self.assertIn(host, ("127.0.0.1", "[::1]"), local)
        # bitcoind's RPC, the shim and at least one nak serve.
        self.assertGreaterEqual(seen, 3)


if __name__ == "__main__":
    unittest.main()
