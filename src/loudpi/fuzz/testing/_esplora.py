"""The Esplora shim: an Esplora server over the sandbox's regtest bitcoind,
serving the routes the library's Esplora adapter asks, by script hash, and
POST /tx:

    /scripthash/:h/txs/mempool                 mempool transactions, at most 50
    /scripthash/:h/txs?after_txid=:txid        mempool after txid, then confirmed
    /scripthash/:h/txs/chain[/:last_seen_txid] confirmed, 25 per page, newest first
    /tx/:txid, /tx/:txid/hex                   one transaction, 404 when unknown
    /blocks/tip/height, /blocks/tip/hash       the tip
    /block-height/:height                      the block hash at a height
    /block/:hash/(status|txids|header)         one block
    POST /tx                                   sendrawtransaction; the txid

Confirmed history comes from getblock 3, from genesis, kept in memory and
brought to the tip when it changes; a reorg drops the blocks above the fork.
Mempool history is read on each request, in the order the node first saw
each transaction. It runs as its own process, so the client under test and
the server share no interpreter:

    python -m loudpi.fuzz.testing._esplora --port P --rpc-url URL --cookie PATH
"""

import argparse
import hashlib
import json
import re
import threading
from collections.abc import Callable
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from ..model.values import RefusedError
from ._rpc import Rpc, RpcError, require_regtest

HOST = "127.0.0.1"
PAGE_SIZE = 25
MEMPOOL_TXS = 50
COIN = Decimal(100_000_000)
MEMPOOL: dict[str, Any] = {"confirmed": False}
INVALID_PARAMETER = -8
INVALID_ADDRESS_OR_KEY = -5

TXS = re.compile(r"/scripthash/([0-9a-f]{64})/txs/(mempool|chain)(?:/([0-9a-f]{64}))?")
ALL = re.compile(r"/scripthash/([0-9a-f]{64})/txs")
TX = re.compile(r"/tx/([0-9a-f]{64})(/hex)?")
BLOCK_HEIGHT = re.compile(r"/block-height/([0-9]{1,10})")
BLOCK = re.compile(r"/block/([0-9a-f]{64})/(txids|header|status)")

Json = dict[str, Any]


def sats(value: Decimal) -> int:
    amount = Decimal(value) * COIN
    if amount != amount.to_integral_value():
        raise RefusedError(f"amount {value} is not a whole number of sats")
    return int(amount)


def scripthash(script_hex: str) -> str:
    """The SHA-256 of a script, not reversed, as a public Esplora takes it."""
    return hashlib.sha256(bytes.fromhex(script_hex)).hexdigest()


def output(core: Json) -> Json:
    script = core["scriptPubKey"]
    found: Json = {"scriptpubkey": script["hex"], "value": sats(core["value"])}
    if "address" in script:
        found["scriptpubkey_address"] = script["address"]
    return found


def tx_input(core: Json, prevout: Json | None) -> Json:
    if "coinbase" in core:
        found: Json = {"txid": "0" * 64, "vout": 0xFFFFFFFF, "prevout": None}
        found["scriptsig"] = core["coinbase"]
    else:
        found = {
            "txid": core["txid"],
            "vout": core["vout"],
            "prevout": None if prevout is None else output(prevout),
            "scriptsig": core["scriptSig"]["hex"],
        }
    if core.get("txinwitness"):
        found["witness"] = list(core["txinwitness"])
    found["is_coinbase"] = "coinbase" in core
    found["sequence"] = core["sequence"]
    return found


def transaction(core: Json, status: Json, prevouts: list[Json | None] | None = None) -> Json:
    if prevouts is None:
        prevouts = [vin.get("prevout") for vin in core["vin"]]
    vin = [tx_input(entry, spent) for entry, spent in zip(core["vin"], prevouts, strict=True)]
    return {
        "txid": core["txid"],
        "version": core["version"],
        "locktime": core["locktime"],
        "vin": vin,
        "vout": [output(entry) for entry in core["vout"]],
        "size": core["size"],
        "weight": core["weight"],
        "status": dict(status),
    }


def touches(tx: Json, hashed: str) -> bool:
    """The transaction pays the script of that hash or spends from it."""
    scripts = [o["scriptpubkey"] for o in tx["vout"]]
    scripts += [i["prevout"]["scriptpubkey"] for i in tx["vin"] if i["prevout"]]
    return any(scripthash(s) == hashed for s in scripts)


class Chain:
    """Confirmed transactions per block, kept in step with the node's tip."""

    def __init__(self, node: Rpc) -> None:
        self.node = node
        self.blocks: list[tuple[str, list[Json]]] = []
        self.lock = threading.Lock()

    def sync(self) -> list[tuple[str, list[Json]]]:
        with self.lock:
            tip = self.node.call("getbestblockhash")
            if self.blocks and self.blocks[-1][0] == tip:
                return list(self.blocks)
            fetched = []
            block_hash = tip
            while True:
                header = self.node.call("getblockheader", block_hash)
                height = header["height"]
                if height < len(self.blocks) and self.blocks[height][0] == block_hash:
                    break
                block = self.node.call("getblock", block_hash, 3)
                status = {
                    "confirmed": True,
                    "block_height": block["height"],
                    "block_hash": block["hash"],
                    "block_time": block["time"],
                }
                fetched.append((block_hash, [transaction(tx, status) for tx in block["tx"]]))
                if height == 0:
                    height = -1
                    break
                block_hash = header["previousblockhash"]
            del self.blocks[height + 1 :]
            self.blocks.extend(reversed(fetched))
            return list(self.blocks)

    def history(self, hashed: str) -> list[Json]:
        return [
            tx for _, txs in reversed(self.sync()) for tx in reversed(txs) if touches(tx, hashed)
        ]

    def page(self, hashed: str, last_seen: str | None = None, size: int = PAGE_SIZE) -> list[Json]:
        txs = self.history(hashed)
        if last_seen is not None:
            txids = [tx["txid"] for tx in txs]
            txs = txs[txids.index(last_seen) + 1 :] if last_seen in txids else []
        return txs[:size]

    def mempool(self, hashed: str) -> list[Json]:
        entries = self.node.call("getrawmempool", True)
        found = []
        for txid in sorted(entries, key=lambda txid: (entries[txid]["time"], txid)):
            tx = self.unconfirmed(txid)
            if tx is not None and touches(tx, hashed):
                found.append(tx)
        return found

    def after(self, hashed: str, after_txid: str | None) -> tuple[int, object]:
        pool = self.mempool(hashed)
        txids = [tx["txid"] for tx in pool]
        last_seen = None
        if after_txid is None:
            rows = pool[:MEMPOOL_TXS]
        elif after_txid in txids:
            rows = pool[txids.index(after_txid) + 1 :][:MEMPOOL_TXS]
        elif self.tx(after_txid) is not None:
            rows, last_seen = [], after_txid
        else:
            return 422, "after_txid not found"
        if len(rows) < MEMPOOL_TXS:
            rows += self.page(hashed, last_seen, MEMPOOL_TXS - len(rows))
        return 200, rows

    def unconfirmed(self, txid: str) -> Json | None:
        try:
            core = self.node.call("getrawtransaction", txid, 1)
            prevouts = [self.prevout(entry) for entry in core["vin"]]
        except RpcError as error:
            if error.code == INVALID_ADDRESS_OR_KEY:
                return None
            raise
        if core.get("blockhash"):
            return None
        return transaction(core, MEMPOOL, prevouts)

    def tx(self, txid: str) -> Json | None:
        for _, txs in reversed(self.sync()):
            for tx in txs:
                if tx["txid"] == txid:
                    return tx
        if txid in self.node.call("getrawmempool"):
            return self.unconfirmed(txid)
        return None

    def prevout(self, entry: Json) -> Json | None:
        if "coinbase" in entry:
            return None
        parent: Json = self.node.call("getrawtransaction", entry["txid"], 1)
        spent: Json = parent["vout"][entry["vout"]]
        return spent


def block_status(node: Rpc, block_hash: str) -> Json:
    off: Json = {"in_best_chain": False, "height": None, "next_best": None}
    try:
        header = node.call("getblockheader", block_hash)
    except RpcError as error:
        if error.code in (INVALID_PARAMETER, INVALID_ADDRESS_OR_KEY):
            return off
        raise
    if header["confirmations"] < 0:
        return off
    return {
        "in_best_chain": True,
        "height": header["height"],
        "next_best": header.get("nextblockhash"),
    }


def known(read: Callable[[], object], name: str) -> tuple[int, object]:
    try:
        return 200, read()
    except RpcError as error:
        if error.code in (INVALID_PARAMETER, INVALID_ADDRESS_OR_KEY):
            return 404, f"{name} not found"
        raise


def route(chain: Chain, path: str) -> tuple[int, object]:
    """Status and body for a GET path. A str body is text, any other JSON."""
    path, _, query = path.partition("?")
    node = chain.node
    if match := TXS.fullmatch(path):
        hashed, kind, last_seen = match.groups()
        if kind == "mempool":
            if last_seen is not None:
                return 404, "Not found"
            return 200, chain.mempool(hashed)[:MEMPOOL_TXS]
        return 200, chain.page(hashed, last_seen)
    if match := ALL.fullmatch(path):
        after_txid = parse_qs(query).get("after_txid", [""])[-1]
        return chain.after(
            match[1], after_txid if re.fullmatch(r"[0-9a-f]{64}", after_txid) else None
        )
    if match := TX.fullmatch(path):
        txid, raw = match.groups()
        if raw:
            return known(lambda: node.call("getrawtransaction", txid, 0), "Transaction")
        found = chain.tx(txid)
        return (404, "Transaction not found") if found is None else (200, found)
    if path == "/blocks/tip/height":
        return 200, str(node.call("getblockcount"))
    if path == "/blocks/tip/hash":
        return 200, node.call("getbestblockhash")
    if match := BLOCK_HEIGHT.fullmatch(path):
        height = int(match[1])
        return known(lambda: node.call("getblockhash", height), "Block")
    if match := BLOCK.fullmatch(path):
        block_hash, part = match.groups()
        if part == "txids":
            return known(lambda: node.call("getblock", block_hash, 1)["tx"], "Block")
        if part == "status":
            return 200, block_status(node, block_hash)
        return known(lambda: node.call("getblockheader", block_hash, False), "Block")
    return 404, "Not found"


class Handler(BaseHTTPRequestHandler):
    server: Server

    def answer(self, status: int, body: object) -> None:
        if isinstance(body, str):
            data, kind = body.encode(), "text/plain"
        else:
            data, kind = json.dumps(body, separators=(",", ":")).encode(), "application/json"
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        try:
            status, body = route(self.server.chain, self.path)
        except (OSError, RpcError) as error:
            status, body = 502, f"bitcoind: {error}"
        self.answer(status, body)

    def do_POST(self) -> None:
        if self.path != "/tx":
            self.answer(404, "Not found")
            return
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode().strip()
        try:
            self.answer(200, self.server.chain.node.call("sendrawtransaction", raw))
        except RpcError as error:
            self.answer(400, f"sendrawtransaction RPC error: {error}")
        except OSError as error:
            self.answer(502, f"bitcoind: {error}")

    def log_message(self, format: str, *args: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, chain: Chain, port: int) -> None:
        self.chain = chain
        super().__init__((HOST, port), Handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--rpc-url", required=True)
    parser.add_argument("--cookie", type=Path, required=True)
    args = parser.parse_args(argv)
    node = Rpc(args.rpc_url, args.cookie)
    require_regtest(node)
    with Server(Chain(node), args.port) as server:
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
