"""JSON-RPC to the sandbox's bitcoind, with its cookie. Amounts come back
as Decimal, never float. The opener has no
proxy handler, so no proxy the environment names ever sees the cookie."""

import base64
import json
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any

from ..model.values import RefusedError

TIMEOUT = 60.0
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class RpcError(Exception):
    """bitcoind answered with an error; code is its RPC error code, or None."""

    def __init__(self, method: str, code: int | None, message: str) -> None:
        super().__init__(f"{method}: {message}" + ("" if code is None else f" (code {code})"))
        self.method = method
        self.code = code


class NotRegtestError(Exception):
    """The node serves a chain other than regtest."""


def number(value: object) -> str:
    if isinstance(value, Decimal):
        return str(value)
    raise RefusedError(f"cannot send {type(value).__name__} over RPC")


class Rpc:
    """One bitcoind RPC endpoint; the cookie is read on each call."""

    def __init__(self, url: str, cookie: Path, timeout: float = TIMEOUT) -> None:
        self.url = url.rstrip("/")
        self.cookie = Path(cookie)
        self.timeout = timeout

    def wallet(self, name: str) -> Rpc:
        return Rpc(f"{self.url.split('/wallet/')[0]}/wallet/{name}", self.cookie, self.timeout)

    def call(self, method: str, *params: object) -> Any:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)},
            default=number,
        ).encode()
        token = base64.b64encode(self.cookie.read_text().strip().encode()).decode()
        request = urllib.request.Request(
            self.url,
            data=body,
            headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
        )
        try:
            with OPENER.open(request, timeout=self.timeout) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            with error:
                status, raw = error.code, error.read()
        try:
            reply = json.loads(raw, parse_float=Decimal)
        except ValueError:
            raise RpcError(method, None, f"HTTP {status} with no JSON body") from None
        failed = reply.get("error") if isinstance(reply, dict) else None
        if failed:
            raise RpcError(method, failed.get("code"), failed.get("message", ""))
        if not isinstance(reply, dict) or "result" not in reply:
            raise RpcError(method, None, f"HTTP {status} with no result")
        return reply["result"]


def require_regtest(rpc: Rpc) -> None:
    """NotRegtestError unless the node serves regtest: before every wallet call."""
    chain = rpc.call("getblockchaininfo")["chain"]
    if chain != "regtest":
        raise NotRegtestError(f"the node serves {chain}, not regtest")
