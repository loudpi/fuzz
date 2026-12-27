"""The Esplora adapter: the chain server of fuzz.Client, the chain a call
given one reads, and its limit on lookups, whose refusal a client may show.

check_chain, which says what a server's first block means, is pure and runs
on the body recorded from public signet Esplora (fixtures/signet). The
client's reads run against a real HTTP server, tests/recorded_server.py: a
process of its own on 127.0.0.1 that answers each route with a recorded
body and logs each path asked, so a test sees which routes a client asked
and in what order. No test reaches past 127.0.0.1, and every read goes
through the client's own fetch, never a stand-in for it: the tests run
real processes only.
"""

import itertools
import json
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

from loudpi.fuzz import bitcoin
from loudpi.fuzz.adapters import USER_AGENT, esplora
from loudpi.fuzz.model.values import BitcoinNetwork, BlockHash, RefusedError, Txid, bitcoin_address
from loudpi.fuzz.network import GENESIS, OWN_BLOCKS
from loudpi.fuzz.ports import ChainSource, ChainTx, History

TESTS = Path(__file__).resolve().parent
SIGNET = TESTS.parent / "fixtures" / "signet"
SERVER = TESTS / "recorded_server.py"
HOST = "esplora.example"
GENESIS_PATH = "/block-height/0"
# The later block the client also reads on signet and mainnet.
OWN_PATHS = {chain: f"/block-height/{height}" for chain, (height, _, _) in OWN_BLOCKS.items()}


def own_block(chain: BitcoinNetwork) -> dict[str, Route]:
    """The routes of chain's own block, by its height and by its status."""
    height, block, _ = OWN_BLOCKS[chain]
    status = json.dumps({"in_best_chain": True, "height": height})
    return {OWN_PATHS[chain]: (200, block), f"/block/{block}/status": (200, status)}


# A block, txid and address of the signet fixtures.
BLOCK = "00000013d9add6d5c488552b4fdd7746a5240025ff1e278361d8f3008930387a"
TXID = "c3d13c47d0836a959849dc8454c97bb9b34457d7e789bff1481bdd1c77fd9346"
OTHER = "0e" * 32
ADDRESS = "tb1qcdgmq9fs3lzukvref3z7v0qd2tpu5l9xat8xxm"
SCRIPT = bitcoin_address(ADDRESS, "signet")
# The scripthash public signet Esplora answers SCRIPT's history for: its SHA-256
# as hashed. It answers the reversed one, as Electrum names it, with an empty
# list, as any script no transaction pays.
SCRIPTHASH = "6e1aecdae5916805ef872356f7753f84542895566841e65a531d188bb2196a9f"
UNKNOWN = "ab" * 32


def recorded(name: str) -> str:
    return (SIGNET / name).read_text(encoding="ascii")


def txid(n: int) -> str:
    return f"{n:064x}"


def body(n: int, height: int | None) -> dict[str, object]:
    """The recorded transaction of tx.json as transaction n: confirmed at
    height, in the block whose hash is the height's, or in the mempool for
    None."""
    found: dict[str, object] = json.loads(recorded("tx.json"))
    found["txid"] = txid(n)
    found["status"] = (
        {"confirmed": False}
        if height is None
        else {"confirmed": True, "block_height": height, "block_hash": txid(height)}
    )
    return found


# A history of 53 confirmed transactions, transaction n at height 1000 - n,
# in pages of 25, newest first, and transaction 100 in the mempool.
PAGES = (range(1, 26), range(26, 51), range(51, 54))
POOL = 100


def page(numbers: range) -> str:
    return json.dumps([body(n, 1000 - n) for n in numbers])


# A route's status and body, and the seconds the server waits before it answers.
type Route = tuple[int, str] | tuple[int, str, float]


def heads(subject: str, wait: float = 0.0) -> dict[str, Route]:
    """The routes of that history under subject, the second chain page sent
    after wait seconds."""
    newest = [body(POOL, None), *(body(n, 1000 - n) for n in PAGES[0])]
    return {
        f"{subject}/txs": (200, json.dumps(newest), 0.0),
        f"{subject}/txs/mempool": (200, json.dumps([body(POOL, None)]), 0.0),
        f"{subject}/txs/chain": (200, page(PAGES[0]), 0.0),
        f"{subject}/txs/chain/{txid(25)}": (200, page(PAGES[1]), wait),
        f"{subject}/txs/chain/{txid(50)}": (200, page(PAGES[2]), 0.0),
    }


def unread(n: int, height: int | None) -> dict[str, object]:
    """Transaction n as body gives it, its inputs without the outputs they
    spend, so the model cannot read it."""
    found = body(n, height)
    found["vin"] = [
        {k: v for k, v in given.items() if k != "prevout"}
        for given in json.loads(recorded("tx.json"))["vin"]
    ]
    return found


def short(pool: list[dict[str, object]], chain: list[dict[str, object]]) -> dict[str, Route]:
    """The routes of a history of one chain page by script: pool, then chain."""
    subject = f"/scripthash/{SCRIPTHASH}"
    return {
        f"{subject}/txs": (200, json.dumps(pool + chain)),
        f"{subject}/txs/mempool": (200, json.dumps(pool)),
        f"{subject}/txs/chain": (200, json.dumps(chain)),
    }


# The sites the server holds, by name, each with the routes it answers.
SITES: dict[str, dict[str, Route]] = {
    # Public signet Esplora, as recorded: its first block, its tip hash, and
    # the history of ADDRESS, one confirmed transaction and an empty mempool.
    "signet": {
        GENESIS_PATH: (200, recorded("block_height_0.txt")),
        **own_block("signet"),
        "/blocks/tip/hash": (200, recorded("blocks_tip_hash.txt")),
        f"/address/{ADDRESS}/txs": (200, recorded("address_txs_chain.json")),
        f"/address/{ADDRESS}/txs/mempool": (200, "[]"),
        f"/address/{ADDRESS}/txs/chain": (200, recorded("address_txs_chain.json")),
        f"/scripthash/{SCRIPTHASH}/txs": (200, recorded("address_txs_chain.json")),
        f"/scripthash/{SCRIPTHASH}/txs/mempool": (200, "[]"),
        f"/scripthash/{SCRIPTHASH}/txs/chain": (200, recorded("address_txs_chain.json")),
        f"/tx/{TXID}": (200, recorded("tx.json")),
        # Another transaction than the one asked for.
        f"/tx/{OTHER}": (200, recorded("tx.json")),
        f"/block/{BLOCK}/status": (200, recorded("block_status.json")),
        f"/block/{UNKNOWN}/status": (200, recorded("block_status_unknown.json")),
        f"/block/{BLOCK}/header": (200, recorded("block_header.txt")),
        # A header sent for a block it does not hash to.
        f"/block/{UNKNOWN}/header": (200, recorded("block_header.txt")),
        "POST /tx": (200, TXID),
    },
    # A mainnet server, to show a broadcast there needs live=True.
    "main": {
        GENESIS_PATH: (200, GENESIS["main"]),
        **own_block("main"),
        "POST /tx": (200, TXID),
    },
    # A custom signet and a chain that left mainnet: the first block is the
    # same, the later one is not, and the right one is on no best chain.
    **{
        f"other-{chain}": {
            GENESIS_PATH: (200, GENESIS[chain]),
            OWN_PATHS[chain]: (200, "ab" * 32),
            f"/block/{OWN_BLOCKS[chain][1]}/status": (200, '{"in_best_chain": false}'),
        }
        for chain in OWN_BLOCKS
    },
    # A server whose first block cannot be read: an error, a body that is no
    # hash, and no route at all.
    "broken": {GENESIS_PATH: (500, "oops")},
    "garbage": {GENESIS_PATH: (200, "not a hash")},
    "missing": {},
    # The history above, by script and by address string, and with its
    # second chain page sent after 3 seconds.
    "heads": heads(f"/scripthash/{SCRIPTHASH}") | heads(f"/address/{ADDRESS}"),
    "slow": heads(f"/scripthash/{SCRIPTHASH}", 3.0) | heads(f"/address/{ADDRESS}", 3.0),
    # A short history with one row the model cannot read, in the chain, and
    # in the mempool.
    "unread-chain": short([body(POOL, None)], [body(1, 999), unread(2, 998)]),
    "unread-pool": short([body(POOL, None), unread(POOL + 1, None)], [body(1, 999)]),
}


class Served:
    """The server process, started once for the module, and the log of the
    paths it was asked."""

    def __init__(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.log = Path(self.folder.name) / "asked"
        self.process = subprocess.Popen(
            [sys.executable, "-I", str(SERVER), str(self.log)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(json.dumps(SITES) + "\n")
        self.process.stdin.flush()
        self.port = int(self.process.stdout.readline())
        self.tokens = itertools.count()

    def base(self, site: str) -> str:
        """A base URL of site that no client read before, so the paths it is
        asked are its own."""
        return f"http://127.0.0.1:{self.port}/{site}/{next(self.tokens)}"

    def asked(self, base: str) -> list[str]:
        """The paths a client of base asked, in order."""
        prefix = base.removeprefix(f"http://127.0.0.1:{self.port}")
        lines = self.log.read_text(encoding="ascii").splitlines() if self.log.exists() else []
        return [line.removeprefix(prefix) for line in lines if line.startswith(prefix + "/")]

    def agents(self, base: str) -> list[str]:
        """The User-Agent of each GET a client of base sent, in order."""
        prefix = base.removeprefix(f"http://127.0.0.1:{self.port}") + "/"
        kept = self.log.with_name(self.log.name + ".agents")
        lines = kept.read_text(encoding="utf-8").splitlines() if kept.exists() else []
        return [line.split(" ", 1)[1] for line in lines if line.startswith(prefix)]

    def close(self) -> None:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.close()
        self.process.wait(timeout=10)
        self.process.stdout.close()
        self.folder.cleanup()


SERVED: list[Served] = []


def setUpModule() -> None:
    SERVED.append(Served())
    unittest.addModuleCleanup(SERVED[0].close)


def served() -> Served:
    return SERVED[0]


def client(chain: BitcoinNetwork, base: str) -> esplora.Call:
    """A call of chain to base, its genesis checked before its first read."""
    return esplora.Call(base, chain=chain)


# Each read of the client, as a call on a client.
READS: dict[str, Callable[[esplora.Call], object]] = {
    "tip_height": lambda c: c.tip_height(),
    "tip_hash": lambda c: c.tip_hash(),
    "block_hash": lambda c: c.block_hash(0),
    "best_height": lambda c: c.best_height(BLOCK),
    "holds_block": lambda c: c.holds_block(BLOCK),
    "block_txids": lambda c: c.block_txids(BLOCK),
    "block_header": lambda c: c.block_header(BLOCK),
    "tx": lambda c: c.tx(TXID),
    "tx_hex": lambda c: c.tx_hex(TXID),
    "utxos": lambda c: c.utxos(ADDRESS),
    "fee_estimates": lambda c: c.fee_estimates(),
    "history": lambda c: c.history(ADDRESS),
    "head": lambda c: c.head(ADDRESS, None),
    # The steps the reads above take, public too.
    "history_of": lambda c: c.history_of(f"/address/{ADDRESS}", ADDRESS),
    "head_of": lambda c: c.head_of(f"/address/{ADDRESS}", ADDRESS, set()),
    "newest": lambda c: c.newest(f"/address/{ADDRESS}", []),
    "read_mempool": lambda c: c.read_mempool(f"/address/{ADDRESS}", []),
    "post": lambda c: c.post("/tx", b"00"),
    "transactions": lambda c: c.transactions(f"/address/{ADDRESS}/txs/chain"),
    "text": lambda c: c.text("/blocks/tip/hash"),
    "get": lambda c: c.get("/blocks/tip/hash"),
    "answer": lambda c: c.answer("/blocks/tip/hash"),
}
# The public method that asks the server nothing: a token of the bucket.
ASK_NOTHING = {"spend"}


class WhatTheFirstBlockSays(unittest.TestCase):
    """check_chain on the text of /block-height/0, with no server."""

    def test_signets_recorded_first_block_is_signets(self) -> None:
        text = esplora.parse_text(HOST, recorded("block_height_0.txt").encode())
        # Raises when the block is not signet's.
        esplora.check_chain(HOST, text, "signet")

    def test_signets_first_block_on_any_other_network_names_signet(self) -> None:
        text = esplora.parse_text(HOST, recorded("block_height_0.txt").encode())
        for chain in ("main", "testnet4", "regtest"):
            with self.subTest(chain=chain):
                with self.assertRaises(esplora.WrongChainError) as caught:
                    esplora.check_chain(HOST, text, chain)
                self.assertEqual(
                    str(caught.exception), f"Esplora at {HOST} serves signet, not {chain}"
                )

    def test_each_networks_first_block_is_its_own(self) -> None:
        for chain, block in GENESIS.items():
            with self.subTest(chain=chain):
                esplora.check_chain(HOST, block, chain)

    def test_a_first_block_of_no_network_is_named_so(self) -> None:
        with self.assertRaises(esplora.WrongChainError) as caught:
            esplora.check_chain(HOST, "ab" * 32, "signet")
        self.assertEqual(
            str(caught.exception), f"Esplora at {HOST} serves an unknown chain, not signet"
        )

    def test_a_first_block_that_is_no_hash_is_no_chain(self) -> None:
        with self.assertRaises(esplora.EsploraError) as caught:
            esplora.check_chain(HOST, "not a hash", "signet")
        self.assertNotIsInstance(caught.exception, esplora.WrongChainError)


class TheChainItServes(unittest.TestCase):
    """Before its first read, a call given a chain checks that the server's
    first block is the first block of that chain, and refuses the server when
    it is not or cannot be read."""

    def test_a_server_of_the_networks_chain_is_read(self) -> None:
        base = served().base("signet")
        found = client("signet", base).tip_hash()
        self.assertEqual(found, recorded("blocks_tip_hash.txt").strip())
        self.assertEqual(
            served().asked(base), [GENESIS_PATH, OWN_PATHS["signet"], "/blocks/tip/hash"]
        )

    def test_a_server_that_shares_the_first_block_alone_is_refused(self) -> None:
        says: tuple[tuple[BitcoinNetwork, str], ...] = (
            ("main", "a chain that left mainnet"),
            ("signet", "a custom signet"),
        )
        for chain, other in says:
            base = served().base(f"other-{chain}")
            with self.subTest(chain=chain):
                with self.assertRaises(esplora.WrongChainError) as caught:
                    client(chain, base).tip_hash()
                self.assertIn(f"than {chain}: it serves {other}", str(caught.exception))
                self.assertEqual(served().asked(base), [GENESIS_PATH, OWN_PATHS[chain]])

    def test_a_server_of_another_chain_is_refused_before_any_read(self) -> None:
        base = served().base("signet")
        with self.assertRaises(esplora.WrongChainError) as caught:
            client("main", base).tip_hash()
        self.assertEqual(
            str(caught.exception), f"Esplora at 127.0.0.1:{served().port} serves signet, not main"
        )
        self.assertEqual(served().asked(base), [GENESIS_PATH])

    def test_every_read_checks_the_chain_first(self) -> None:
        for name, read in READS.items():
            base = served().base("signet")
            with self.subTest(read=name):
                with self.assertRaises(esplora.WrongChainError):
                    read(client("regtest", base))
                self.assertEqual(served().asked(base), [GENESIS_PATH])

    def test_every_public_method_is_a_read_checked_here_or_asks_nothing(self) -> None:
        # A new method that reaches the server is a read that must check the
        # chain: it joins READS, or it stays private.
        public = {
            name
            for name, member in vars(esplora.Call).items()
            if callable(member) and not name.startswith("_")
        }
        self.assertEqual(public - ASK_NOTHING, set(READS))

    def test_a_client_checks_the_chain_once_and_a_new_client_again(self) -> None:
        base = served().base("signet")
        first = client("signet", base)
        first.tip_hash()
        first.tip_hash()
        client("signet", base).tip_hash()
        asked = served().asked(base)
        self.assertEqual(asked.count(GENESIS_PATH), 2)
        self.assertEqual(asked.count(OWN_PATHS["signet"]), 2)
        self.assertEqual(asked.count("/blocks/tip/hash"), 3)

    def test_a_first_block_that_cannot_be_read_refuses_the_server(self) -> None:
        for site in ("broken", "garbage", "missing"):
            base = served().base(site)
            with self.subTest(site=site):
                with self.assertRaises(esplora.EsploraError) as caught:
                    client("signet", base).tip_hash()
                self.assertNotIsInstance(caught.exception, esplora.WrongChainError)
                self.assertEqual(served().asked(base), [GENESIS_PATH])


class ChainSourceReads(unittest.TestCase):
    """fuzz.Esplora is the ChainSource of a fuzz.Client: each read within its
    own timeout, a Bitcoin address read by its output script."""

    def setUp(self) -> None:
        self.base = served().base("signet")
        self.source: ChainSource = esplora.Esplora(self.base)

    def test_the_genesis_and_the_tip(self) -> None:
        self.assertEqual(self.source.genesis(5.0), recorded("block_height_0.txt").strip())
        self.assertEqual(self.source.tip(5.0), recorded("blocks_tip_hash.txt").strip())

    def test_a_block_on_the_best_chain_and_one_not(self) -> None:
        self.assertTrue(self.source.in_best_chain(BlockHash(BLOCK), 5.0))
        self.assertFalse(self.source.in_best_chain(BlockHash(UNKNOWN), 5.0))

    def test_a_history_by_output_script(self) -> None:
        found = self.source.history(SCRIPT, BlockHash(BLOCK), 5.0)
        self.assertTrue(found.complete)
        self.assertEqual([tx.transaction.txid for tx in found.transactions], [TXID])
        self.assertEqual([tx.block for tx in found.transactions], [BLOCK])
        asked = served().asked(self.base)
        self.assertIn(f"/scripthash/{SCRIPTHASH}/txs", asked)
        self.assertFalse([path for path in asked if path.startswith("/address/")])

    def test_one_transaction_and_one_unknown(self) -> None:
        found = self.source.transaction(Txid(TXID), 5.0)
        assert found is not None
        self.assertEqual((found.transaction.txid, found.block), (TXID, BLOCK))
        self.assertIsNone(self.source.transaction(Txid(UNKNOWN), 5.0))

    def test_a_transaction_that_is_not_the_one_asked_for_is_refused(self) -> None:
        with self.assertRaises(esplora.EsploraError):
            self.source.transaction(Txid(OTHER), 5.0)

    def test_a_transaction_carries_its_block_s_height_and_time(self) -> None:
        found = self.source.transaction(Txid(TXID), 5.0)
        assert found is not None
        self.assertEqual((found.height, found.time), (326091, 1791832801))

    def test_a_history_carries_each_block_s_time(self) -> None:
        found = self.source.history(SCRIPT, BlockHash(BLOCK), 5.0)
        self.assertEqual([tx.time for tx in found.transactions], [1791832801])

    def test_a_block_s_header_is_its_80_bytes(self) -> None:
        found = self.source.header(BlockHash(BLOCK), 5.0)
        self.assertEqual(found, bytes.fromhex(recorded("block_header.txt").strip()))
        self.assertIn(f"/block/{BLOCK}/header", served().asked(self.base))

    def test_a_header_that_does_not_hash_to_its_block_is_refused(self) -> None:
        with self.assertRaises(esplora.EsploraError):
            self.source.header(BlockHash(UNKNOWN), 5.0)

    def test_a_broadcast_posts_the_hex_and_reads_the_txid(self) -> None:
        raw = bytes.fromhex(recorded("tx_hex.txt").strip())
        self.assertEqual(self.source.broadcast(raw, 5.0), TXID)
        self.assertIn(f"/tx {raw.hex()}", served().asked(self.base))

    def test_a_broadcast_to_mainnet_needs_live_and_posts_nothing_without(self) -> None:
        raw = bytes.fromhex(recorded("tx_hex.txt").strip())
        base = served().base("main")
        with self.assertRaises(RefusedError):
            esplora.Esplora(base).broadcast(raw, 5.0)
        self.assertEqual([p for p in served().asked(base) if p.startswith("/tx")], [])
        self.assertEqual(esplora.Esplora(base).broadcast(raw, 5.0, live=True), TXID)
        self.assertIn(f"/tx {raw.hex()}", served().asked(base))

    def test_every_request_names_the_library(self) -> None:
        self.assertEqual(
            esplora.request("https://x.example/", USER_AGENT).get_header("User-agent"),
            USER_AGENT,
        )
        self.assertTrue(USER_AGENT.startswith("loudpi-fuzz/"))


def parsed(n: int, height: int | None) -> bitcoin.Tx:
    return esplora.parse_transaction(HOST, json.dumps(body(n, height)).encode())


def chained(n: int, height: int | None) -> ChainTx:
    found = esplora.chain_tx(parsed(n, height))
    assert found is not None
    return found


def ids(txs: tuple[ChainTx, ...]) -> list[str]:
    return [tx.transaction.txid for tx in txs]


def numbered(*pages: range) -> list[str]:
    return [txid(n) for numbers in pages for n in numbers]


class Heads(unittest.TestCase):
    """The newest part of an address's history: the mempool, then chain
    pages until a full one holds a confirmed transaction the caller keeps,
    by output script for fuzz.Esplora and by address string for Call.head."""

    def test_a_head_with_nothing_kept_is_the_whole_history(self) -> None:
        base = served().base("heads")
        found = esplora.Esplora(base).head(SCRIPT, None, 5.0)
        self.assertEqual((found.whole, found.complete), (True, True))
        self.assertEqual([(tx.block, tx.height) for tx in found.mempool], [(None, None)])
        self.assertEqual(ids(found.mempool), [txid(POOL)])
        self.assertEqual(ids(found.confirmed), numbered(*PAGES))
        self.assertEqual(
            [(tx.block, tx.height) for tx in found.confirmed[:2]],
            [(txid(999), 999), (txid(998), 998)],
        )
        subject = f"/scripthash/{SCRIPTHASH}"
        self.assertEqual(
            served().asked(base),
            [
                f"{subject}/txs",
                f"{subject}/txs/chain/{txid(25)}",
                f"{subject}/txs/chain/{txid(50)}",
            ],
        )

    def test_a_head_stops_at_the_first_full_page_holding_a_kept_confirmed_transaction(
        self,
    ) -> None:
        # Transaction 5 is kept from the mempool, so it is no known txid and
        # the first page does not stop the read; transaction 30 is kept
        # confirmed, so the second does.
        kept = History((chained(5, None), chained(30, 970)), True)
        base = served().base("heads")
        found = esplora.Esplora(base).head(SCRIPT, kept, 5.0)
        self.assertEqual((found.whole, found.complete), (False, True))
        self.assertEqual(ids(found.confirmed), numbered(*PAGES[:2]))
        self.assertNotIn(f"/scripthash/{SCRIPTHASH}/txs/chain/{txid(50)}", served().asked(base))

    def test_a_head_out_of_time_holds_what_was_read(self) -> None:
        found = esplora.Esplora(served().base("slow")).head(SCRIPT, None, 1.0)
        self.assertEqual((found.whole, found.complete), (False, False))
        self.assertEqual(ids(found.mempool), [txid(POOL)])
        self.assertEqual(ids(found.confirmed), numbered(PAGES[0]))

    def test_a_transaction_the_model_cannot_read_is_left_out_and_the_head_is_not_complete(
        self,
    ) -> None:
        for site in ("unread-chain", "unread-pool"):
            with self.subTest(site):
                found = esplora.Esplora(served().base(site)).head(SCRIPT, None, 5.0)
                self.assertEqual(ids(found.mempool), [txid(POOL)])
                self.assertEqual(ids(found.confirmed), [txid(1)])
                self.assertEqual((found.whole, found.complete), (True, False))

    def test_call_head_reads_by_address_string_and_answers_as_before(self) -> None:
        pool = (parsed(POOL, None),)

        def chain(*pages: range) -> tuple[bitcoin.Tx, ...]:
            return tuple(parsed(n, 1000 - n) for numbers in pages for n in numbers)

        kept = bitcoin.History(ADDRESS, (parsed(5, None), parsed(30, 970)), True)
        base = served().base("heads")
        self.assertEqual(
            esplora.Call(base).head(ADDRESS, kept),
            bitcoin.Head(ADDRESS, pool, chain(*PAGES[:2]), False, True, True),
        )
        self.assertEqual(
            esplora.Call(base).head(ADDRESS, None),
            bitcoin.Head(ADDRESS, pool, chain(*PAGES), True, True, True),
        )
        self.assertEqual(
            esplora.Call(served().base("slow"), 1.0).head(ADDRESS, None),
            bitcoin.Head(ADDRESS, pool, chain(PAGES[0]), False, False, True),
        )
        self.assertTrue(all(path.startswith("/address/") for path in served().asked(base)))


# The ways the two electrs answer /txs: Blockstream sends 50 mempool
# transactions and a chain page, mempool/electrs 50 in all, or what its
# operator set, here 25 and 30.
SERVERS = ("blockstream", "mempool", "mempool set to 10", "mempool set to 25", "mempool set to 30")


class Modelled(esplora.Call):
    """A server holding pool and chain, newest first, that answers the three
    history routes as server does, with no socket."""

    def __init__(
        self, server: str, pool: list[int], chain: list[int], short_is_whole: bool = False
    ) -> None:
        super().__init__(f"https://{HOST}", short_is_whole=short_is_whole)
        self.server, self.pool, self.chain_held = server, list(pool), list(chain)
        self.cap = int(server.rpartition(" ")[2]) if " set to " in server else 50
        self.paths: list[str] = []
        self.confirms: int | None = None

    def rows(self, pool: list[int], chain: list[int]) -> list[dict[str, object]]:
        return [body(n, None) for n in pool] + [body(n, 1000 + n) for n in chain]

    def after(self, last: str) -> list[int]:
        at = next(i for i, n in enumerate(self.chain_held) if txid(n) == last)
        return self.chain_held[at + 1 :]

    def _fetch(self, path: str, data: bytes | None = None) -> tuple[int, bytes]:
        self.paths.append(path.removeprefix(f"/address/{ADDRESS}"))
        route = self.paths[-1]
        if route == "/txs":
            pool = self.pool[: self.cap]
            room = 25 if self.server == "blockstream" else self.cap - len(pool)
            found = self.rows(pool, self.chain_held[:room])
        elif route == "/txs/mempool":
            found = self.rows(self.pool[: self.cap], [])
        elif route.startswith("/txs?after_txid="):
            if self.server == "blockstream":
                found = self.rows(self.pool[:50], self.chain_held[:25])
            else:
                last = route.partition("=")[2]
                at = next(i for i, n in enumerate(self.pool) if txid(n) == last)
                rest = self.pool[at + 1 :][: self.cap]
                found = self.rows(rest, self.chain_held[: self.cap - len(rest)])
        else:
            last = route.removeprefix("/txs/chain").removeprefix("/")
            found = self.rows([], (self.after(last) if last else self.chain_held)[:25])
        # The payment confirms once the first answer is sent.
        if self.confirms is not None and len(self.paths) == 1:
            self.pool.remove(self.confirms)
            self.chain_held.insert(0, self.confirms)
        return 200, json.dumps(found).encode()


def two_reads(call: esplora.Call) -> tuple[list[str], bool]:
    """The txids and mempool_complete of the read before /txs: the mempool,
    then every chain page."""
    subject = f"/address/{ADDRESS}"
    txs: list[bitcoin.Tx] = []
    whole = call.read_mempool(subject, txs)
    path: str | None = f"{subject}/txs/chain"
    seen: set[str] = set()
    while path is not None:
        page_ = call.transactions(path)
        txs += page_
        path = esplora.following(HOST, subject, page_, seen)
    return [tx.txid for tx in bitcoin.dedupe(txs)], whole


class OneRequest(unittest.TestCase):
    """/txs for the mempool and, where it can, the first chain page."""

    POOLS = (0, 1, 23, 24, 25, 26, 49, 50, 51, 120)
    CHAINS = (0, 1, 10, 23, 24, 25, 26, 40, 49, 50, 51, 75, 100, 101)

    def test_every_history_reads_as_the_two_reads_do(self) -> None:
        for server in SERVERS:
            for m in self.POOLS:
                for c in self.CHAINS:
                    pool, chain = list(range(2000, 2000 + m)), list(range(c, 0, -1))
                    with self.subTest(server=server, mempool=m, chain=c):
                        before = two_reads(Modelled(server, pool, chain))
                        # A server set under 25 is never seen to send 25.
                        for said in (False, True) if server != "mempool set to 10" else (False,):
                            found = Modelled(server, pool, chain, said).history(ADDRESS)
                            read = [tx.txid for tx in found.txs], found.mempool_complete
                            self.assertEqual(read, before)
                            self.assertTrue(found.complete)
                            head = Modelled(server, pool, chain, said).head(ADDRESS, None)
                            self.assertEqual(
                                [tx.txid for tx in (*head.mempool, *head.confirmed)], read[0]
                            )

    def test_a_short_history_of_an_unseen_server_reads_the_chain_too(self) -> None:
        for server in SERVERS:
            with self.subTest(server=server):
                call = Modelled(server, [2000], [1])
                call.history(ADDRESS)
                self.assertEqual(call.paths, ["/txs", "/txs/chain"])

    def test_a_short_history_takes_one_request(self) -> None:
        for server in ("blockstream", "mempool", "mempool set to 30"):
            for m, c in ((0, 0), (0, 1), (1, 0), (4, 20), (24, 0)):
                with self.subTest(server=server, mempool=m, chain=c):
                    pool, chain = list(range(2000, 2000 + m)), list(range(c, 0, -1))
                    call = Modelled(server, pool, chain, True)
                    call.history(ADDRESS)
                    self.assertEqual(call.paths, ["/txs"])

    def test_confirmed_ones_cut_to_make_room_are_read_again(self) -> None:
        call = Modelled("mempool", list(range(2000, 2010)), list(range(20, 0, -1)), True)
        call.history(ADDRESS)
        self.assertEqual(call.paths, ["/txs", "/txs/chain"])

    def test_a_long_mempool_takes_the_two_reads(self) -> None:
        for server in ("blockstream", "mempool", "mempool set to 25", "mempool set to 30"):
            with self.subTest(server=server):
                call = Modelled(server, list(range(2000, 2025)), [1])
                call.history(ADDRESS)
                self.assertEqual(call.paths, ["/txs", "/txs/mempool", "/txs/chain"])

    def test_a_payment_that_confirms_between_two_reads_is_read_once_and_confirmed(self) -> None:
        for server in SERVERS:
            for m, c in ((3, 60), (10, 20), (30, 5)):
                with self.subTest(server=server, mempool=m, chain=c):
                    pool = list(range(2000, 2000 + m))
                    call = Modelled(server, pool, list(range(c, 0, -1)))
                    call.confirms = pool[1]
                    found = call.history(ADDRESS)
                    read = [tx.txid for tx in found.txs]
                    before = Modelled(server, pool, list(range(c, 0, -1)))
                    before.confirms = pool[1]
                    self.assertLessEqual(set(two_reads(before)[0]), set(read))
                    self.assertEqual(len(read), len(set(read)))
                    self.assertIn(txid(pool[1]), read)

    def test_an_answer_cut_short_fails_the_read(self) -> None:
        class Cut(Modelled):
            def _fetch(self, path: str, data: bytes | None = None) -> tuple[int, bytes]:
                status, found = super()._fetch(path, data)
                return status, found[: len(found) // 2]

        with self.assertRaises(esplora.EsploraError):
            Cut("mempool", [2000], [1]).history(ADDRESS)

    def test_an_answer_over_the_size_limit_takes_the_two_reads(self) -> None:
        class Large(Modelled):
            def _fetch(self, path: str, data: bytes | None = None) -> tuple[int, bytes]:
                if path.endswith("/txs"):
                    self.paths.append("/txs")
                    raise esplora.failure(HOST, esplora.BodyTooLargeError())
                return super()._fetch(path, data)

        call = Large("blockstream", [2000], [1])
        self.assertEqual([tx.txid for tx in call.history(ADDRESS).txs], [txid(2000), txid(1)])
        self.assertEqual(call.paths, ["/txs", "/txs/mempool", "/txs/chain"])

    def test_an_unconfirmed_transaction_after_a_confirmed_one_takes_the_two_reads(self) -> None:
        self.assertIsNone(esplora.newest_page([parsed(1, 999), parsed(POOL, None)]))


class ShortIsWhole(unittest.TestCase):
    def test_a_server_keeps_it_for_each_call_and_under_another_name(self) -> None:
        for said in (False, True):
            server = esplora.Esplora(f"https://{HOST}", short_is_whole=said)
            for found in (server, server.named("someone/1")):
                self.assertEqual(found.call(5.0).short_is_whole, said)


class Bucket(unittest.TestCase):
    def test_a_client_out_of_tokens_is_busy_and_says_when_to_try_again(self) -> None:
        class Empty:
            per_minute = 3

            def take(self, now: float) -> float:
                return 4.2

        found = esplora.Call(f"https://{HOST}", chain="signet", bucket=Empty())
        with self.assertRaises(esplora.BusyError) as caught:
            found.spend()
        self.assertEqual(
            str(caught.exception),
            "Esplora at esplora.example is asked at most 3 times a minute; try again in 5 s",
        )


if __name__ == "__main__":
    unittest.main()
