"""testing.sandbox(): real processes on 127.0.0.1 for a test run:

- bitcoind -regtest, its datadir in the sandbox folder, a miner wallet with
  101 blocks so coins are spendable;
- the Esplora shim (testing._esplora), its own process over bitcoind's RPC;
- nak serve --blossom: one relay and one Blossom server on one port;
  and more nak relays a test asks for, each one it can stop and start again
  on its port (Restartable).

Each child gets an environment built here: PATH holds only the folders of
the binaries, HOME and TMPDIR are in the sandbox folder, and nothing else is
passed, so no NOSTR_* or proxy variable reaches one. The keys: throwaway
keys the sandbox makes · inside the test process, bitcoind's wallets in the
sandbox folder and nak's environment, on this machine · read by the test
run only, gone with the folder at exit. A secret goes to nak as
NOSTR_SECRET_KEY, never on argv, where ps shows it. Each process takes a
free port, tried again on a lost race; everything stops on exit and on error.
sandbox() raises MissingToolError, never a skip, on a missing binary or one
older than its minimum.

signer() and wallet() meet the Signer and Wallet ports but are built on nak,
bitcoind and testing._reference, never on NsecSigner, WifWallet or
model.bip322, so the library's reader is checked against another's writer.
"""

import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from decimal import Decimal
from pathlib import Path
from typing import Any

from ..adapters import USER_AGENT
from ..adapters._held import KeyHolder
from ..adapters.esplora import Esplora
from ..client import Client
from ..model.values import (
    BitcoinAddress,
    BlockHash,
    FuzzError,
    Key,
    RefusedError,
    Sats,
    Txid,
)
from . import _reference
from ._rpc import Rpc, RpcError, require_regtest

# The oldest versions the sandbox runs.
MINIMUM: Mapping[str, tuple[int, ...]] = {"bitcoind": (32, 1), "nak": (0, 22, 3)}
VERSION = re.compile(r"v(\d+(?:\.\d+)+)")
HOST = "127.0.0.1"
COIN = Decimal(100_000_000)
FUNDING = Decimal("1")
FEE_RATE = 2  # sat/vB
READY_SECONDS = 30.0
# Fuzz's data output: OP_RETURN, one push of FUZZ and the key (Fuzz Patronage, Fuzz Output).
FUZZ = "46555a5a"


class MissingToolError(FuzzError):
    """A binary the sandbox runs is missing or older than its minimum."""


def tool(name: str) -> str:
    """The path of name, checked against its minimum version."""
    path = shutil.which(name)
    if path is None:
        raise MissingToolError(f"{name} is not on PATH; the sandbox needs it")
    flag = "-version" if name == "bitcoind" else "--version"
    # bitcoind makes its default datadir even to print its version, so it is
    # pointed at a folder of its own that is removed after.
    with tempfile.TemporaryDirectory(prefix="fuzz-version-") as home:
        text = subprocess.run(
            [path, flag, f"-datadir={home}"] if name == "bitcoind" else [path, flag],
            capture_output=True,
            text=True,
            timeout=30,
            env={"HOME": home},
            check=False,
        ).stdout
    found = VERSION.search(text)
    version = tuple(int(n) for n in found[1].split(".")) if found else ()
    if version < MINIMUM[name]:
        least = ".".join(map(str, MINIMUM[name]))
        raise MissingToolError(f"{name} is older than {least}, or gave no version")
    return path


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port: int = probe.getsockname()[1]
        return port


def listening(port: int) -> bool:
    try:
        with socket.create_connection((HOST, port), timeout=0.5):
            return True
    except OSError:
        return False


def btc(amount: int) -> Decimal:
    return (Decimal(amount) / COIN).quantize(Decimal("0.00000001"))


class Child:
    """One process of the sandbox, stopped on stop()."""

    def __init__(self, name: str, process: subprocess.Popen[bytes]) -> None:
        self.name = name
        self.process = process

    @property
    def pid(self) -> int:
        return self.process.pid

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=15)


class NakSigner(KeyHolder):
    """A Signer on nak and a throwaway key: nak signs each event, the key in
    its environment, the event on stdin."""

    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox
        self._secret = secrets.token_hex(32)
        found = self.sign({"kind": 1, "tags": [], "content": "", "created_at": 0})
        self._key = Key(str(found["pubkey"]))

    @property
    def key(self) -> Key:
        return self._key

    def sign(self, unsigned: Mapping[str, object]) -> dict[str, object]:
        template = {name: unsigned[name] for name in ("kind", "tags", "content", "created_at")}
        done = subprocess.run(
            [self._sandbox.nak, "event", "--ts", str(template["created_at"])],
            input=json.dumps(template),
            capture_output=True,
            text=True,
            timeout=30,
            env={**self._sandbox.env, "NOSTR_SECRET_KEY": self._secret},
            check=False,
        )
        if done.returncode != 0:
            raise RefusedError("nak did not sign the event")
        signed: dict[str, object] = json.loads(done.stdout.strip().splitlines()[-1])
        return signed

    def __repr__(self) -> str:
        return "NakSigner(<throwaway key>)"


class CoreWallet(KeyHolder):
    """A Wallet on a bitcoind descriptor wallet of the sandbox, funded with
    one bitcoin. It signs PSBTs with walletprocesspsbt and BIP-322 messages
    by signing to_sign, laid out by testing._reference, the same way."""

    def __init__(self, sandbox: Sandbox, name: str) -> None:
        self._sandbox = sandbox
        self.name = name
        self.rpc = sandbox.rpc.wallet(name)
        require_regtest(sandbox.rpc)
        sandbox.rpc.call("createwallet", name)
        self.address_text: str = self.rpc.call("getnewaddress", "", "bech32")
        script = self.rpc.call("getaddressinfo", self.address_text)["scriptPubKey"]
        self._address = BitcoinAddress(bytes.fromhex(script))

    @property
    def bitcoin_address(self) -> BitcoinAddress:
        return self._address

    def sign_psbt(self, psbt: bytes) -> bytes:
        import base64

        done = self.rpc.call("walletprocesspsbt", base64.b64encode(psbt).decode(), True, "ALL")
        return base64.b64decode(done["psbt"])

    def sign_message(self, message: bytes) -> str:
        psbt = _reference.to_sign_psbt(bytes(self._address), message)
        signed = self.rpc.call("walletprocesspsbt", psbt, True, "ALL", True, True)
        final = self._sandbox.rpc.call("finalizepsbt", signed["psbt"], True)
        if not final["complete"]:
            raise RefusedError("bitcoind did not sign BIP-322's to_sign")
        tx = self._sandbox.rpc.call("decoderawtransaction", final["hex"])
        return _reference.simple([bytes.fromhex(item) for item in tx["vin"][0]["txinwitness"]])

    def __repr__(self) -> str:
        return f"CoreWallet({self.address_text})"


class Restartable:
    """A nak relay on one port of 127.0.0.1, which a test stops and starts
    again there. nak holds its events in memory: each start serves the
    events given, and none of those sent before."""

    def __init__(self, sandbox: Sandbox, negentropy: bool) -> None:
        self.sandbox = sandbox
        self.negentropy = negentropy
        self.port = free_port()
        self.child: Child | None = None
        self.starts = 0

    @property
    def url(self) -> str:
        return f"ws://{HOST}:{self.port}"

    def start(self, events: Sequence[Mapping[str, object]] = ()) -> None:
        """Start nak, serving events; the first start tries another port
        when one was taken. Refused while it runs."""
        if self.child is not None:
            raise RefusedError(f"the relay on port {self.port} is running")
        tries = 3 if self.starts == 0 else 1
        for _ in range(tries):
            argv = [self.sandbox.nak, "serve", "--hostname", HOST, "--port", str(self.port)]
            argv += ["--negentropy"] if self.negentropy else []
            if events:
                path = self.sandbox.folder / f"events-{self.port}-{self.starts}.jsonl"
                path.write_text("".join(json.dumps(dict(e)) + "\n" for e in events))
                argv += ["--events", str(path)]
            self.starts += 1
            child = self.sandbox._spawn("nak-serve", argv)
            until = time.monotonic() + READY_SECONDS
            while time.monotonic() < until and child.process.poll() is None:
                if listening(self.port):
                    self.child = child
                    return
                time.sleep(0.05)
            child.stop()
            if tries > 1:
                self.port = free_port()
        raise MissingToolError(f"nak did not start on port {self.port}")

    def stop(self) -> None:
        if self.child is not None:
            self.child.stop()
            self.child = None


class Sandbox:
    """The processes of one sandbox, and what a test asks of them."""

    def __init__(self, folder: Path, stack: ExitStack) -> None:
        self.folder = folder
        self._stack = stack
        self.bitcoind = tool("bitcoind")
        self.nak = tool("nak")
        (folder / "home").mkdir()
        (folder / "tmp").mkdir()
        paths = {str(Path(p).parent) for p in (self.bitcoind, self.nak, sys.executable)}
        self.env = {
            "PATH": os.pathsep.join(sorted(paths)),
            "HOME": str(folder / "home"),
            "TMPDIR": str(folder / "tmp"),
        }
        self.children: list[Child] = []
        self._wallets = 0
        self.rpc = self._start_bitcoind()
        require_regtest(self.rpc)
        self.rpc.call("createwallet", "miner")
        self.miner = self.rpc.wallet("miner")
        self.miner_address: str = self.miner.call("getnewaddress", "", "bech32")
        self.mine(101)
        self.esplora_port = self._start(
            "esplora",
            lambda port: [
                sys.executable,
                "-m",
                "loudpi.fuzz.testing._esplora",
                "--port",
                str(port),
                "--rpc-url",
                self.rpc.url,
                "--cookie",
                str(self.rpc.cookie),
            ],
        )
        self.relay_url = self.relay(blossom=True)

    # The processes.

    def _spawn(self, name: str, argv: list[str], env: dict[str, str] | None = None) -> Child:
        log = open(self.folder / f"{name}-{len(self.children)}.log", "wb")  # noqa: SIM115
        self._stack.callback(log.close)
        process = subprocess.Popen(
            argv,
            env=env or self.env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            cwd=self.folder,
        )
        child = Child(name, process)
        self.children.append(child)
        self._stack.callback(child.stop)
        return child

    def _start(self, name: str, argv: Any) -> int:
        """Start name on a free port, tried again when another took it first."""
        for _ in range(3):
            port = free_port()
            child = self._spawn(name, argv(port))
            until = time.monotonic() + READY_SECONDS
            while time.monotonic() < until and child.process.poll() is None:
                if listening(port):
                    return port
                time.sleep(0.05)
            child.stop()
        raise MissingToolError(f"{name} did not start; its log is in the sandbox folder")

    def _start_bitcoind(self) -> Rpc:
        datadir = self.folder / "bitcoin"
        datadir.mkdir()
        for _ in range(3):
            port = free_port()
            child = self._spawn(
                "bitcoind",
                [
                    self.bitcoind,
                    "-regtest",
                    f"-datadir={datadir}",
                    "-txindex=1",
                    "-listen=0",
                    f"-rpcport={port}",
                    f"-rpcbind={HOST}",
                    f"-rpcallowip={HOST}",
                    "-fallbackfee=0.00001",
                    "-printtoconsole=0",
                ],
            )
            rpc = Rpc(f"http://{HOST}:{port}", datadir / "regtest" / ".cookie")
            until = time.monotonic() + READY_SECONDS
            while time.monotonic() < until and child.process.poll() is None:
                try:
                    rpc.call("getblockchaininfo")
                    return rpc
                except OSError, RpcError:
                    time.sleep(0.1)
            child.stop()
        raise MissingToolError("bitcoind did not start; its log is in the sandbox folder")

    # What a test asks.

    def client(self, *, user_agent: str = USER_AGENT) -> Client:
        """A regtest fuzz.Client on the sandbox: the shim, the relay, the
        Blossom server, loopback admitted."""
        return Client(
            chain="regtest",
            chain_server=Esplora(f"http://{HOST}:{self.esplora_port}", user_agent=user_agent),
            read_relays=[self.relay_url],
            write_relays=[self.relay_url],
            blossom_servers=[self.blossom_url],
            loopback=True,
            user_agent=user_agent,
        )

    @property
    def blossom_url(self) -> str:
        return self.relay_url.replace("ws://", "http://", 1)

    def relay(self, *, blossom: bool = False) -> str:
        """One more nak relay, its URL; with blossom a Blossom server too."""
        extra = ["--blossom"] if blossom else []
        port = self._start(
            "nak-serve",
            lambda port: [self.nak, "serve", "--hostname", HOST, "--port", str(port), *extra],
        )
        return f"ws://{HOST}:{port}"

    def restartable(
        self, events: Sequence[Mapping[str, object]] = (), *, negentropy: bool = False
    ) -> Restartable:
        """One more nak relay, serving events, started; with negentropy it
        answers NIP-77."""
        found = Restartable(self, negentropy)
        found.start(events)
        return found

    def signer(self) -> NakSigner:
        """A Signer on nak with a throwaway key."""
        return NakSigner(self)

    def bunker(self) -> str:
        """A nak bunker on the sandbox relay with a throwaway key: its bunker
        URI, for BunkerSigner. nak writes the key to its log to say how to
        restart it; the URI is read from there, the key never shown."""
        env = {**self.env, "NOSTR_SECRET_KEY": secrets.token_hex(32)}
        child = self._spawn("nak-bunker", [self.nak, "bunker", self.relay_url], env)
        log = self.folder / f"nak-bunker-{len(self.children) - 1}.log"
        until = time.monotonic() + READY_SECONDS
        while time.monotonic() < until and child.process.poll() is None:
            for line in log.read_text(errors="replace").splitlines():
                if line.strip().startswith("bunker: "):
                    return line.strip().removeprefix("bunker: ")
            time.sleep(0.05)
        raise MissingToolError("nak bunker gave no bunker URI")

    def wallet(self) -> CoreWallet:
        """A Wallet on a new bitcoind wallet with a throwaway key, funded
        with one bitcoin, confirmed."""
        self._wallets += 1
        found = CoreWallet(self, f"wallet{self._wallets}")
        self.miner.call("sendtoaddress", found.address_text, FUNDING)
        self.mine()
        return found

    def pay(self, wallet: CoreWallet, pay: Sequence[tuple[str, Sats]], name: Key) -> Txid:
        """Pay from wallet, in the name of name: the payments and one Fuzz
        output, funded, signed and sent by bitcoind. Unconfirmed until mine()."""
        require_regtest(self.rpc)
        outputs: list[dict[str, object]] = [{text: btc(sats)} for text, sats in pay]
        outputs.append({"data": FUZZ + name})
        raw = wallet.rpc.call("createrawtransaction", [], outputs)
        funded = wallet.rpc.call("fundrawtransaction", raw, {"fee_rate": FEE_RATE})
        signed = wallet.rpc.call("signrawtransactionwithwallet", funded["hex"])
        return Txid(self.rpc.call("sendrawtransaction", signed["hex"]))

    def mine(self, blocks: int = 1) -> BlockHash:
        """Mine blocks to the miner; the hash of the last. The test's clock."""
        return BlockHash(self.rpc.call("generatetoaddress", blocks, self.miner_address)[-1])

    def reorg(self, depth: int) -> None:
        """Replace the top depth blocks with depth + 1 empty ones, so the
        transactions they held go back to the mempool."""
        height = self.rpc.call("getblockcount")
        self.rpc.call("invalidateblock", self.rpc.call("getblockhash", height - depth + 1))
        for _ in range(depth + 1):
            self.rpc.call("generateblock", self.miner_address, [])


@contextmanager
def sandbox() -> Iterator[Sandbox]:
    """A Sandbox in a new folder; every process stopped and the folder gone
    on exit, an error included."""
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="fuzz-sandbox-")))
        yield Sandbox(folder, stack)
