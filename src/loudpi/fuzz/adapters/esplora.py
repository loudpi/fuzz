"""The Esplora adapter: the chain server of fuzz.Client, as fuzz.Esplora(url).

Esplora is a ChainSource (loudpi.fuzz.ports): it reads the genesis, the tip,
whether a block is on the best chain, a block's header, the history of a
Bitcoin address by its output script and the newest part of it, one
transaction, each with its block's height and time, and sends a signed
one. fuzz.Client checks the server's genesis, /block-height/0,
against GENESIS of its chain before its first chain call. A Call, one
call's reads within one timeout, does the same itself when given a chain,
and refuses the server with WrongChainError when it is another's, or with
EsploraError when it cannot be read, so a client made for signet never
reads mainnet's chain, nor the reverse. The routes:

    /address/:a/... and /scripthash/:h/...   the same routes, by string or by script
    /address/:a/txs                          mempool transactions, then the newest confirmed
    /address/:a/txs/mempool                  the address's mempool transactions
    /address/:a/txs?after_txid=:txid         mempool transactions after txid, then confirmed
    /address/:a/txs/chain[/:last_seen_txid]  confirmed history, 25 per page, newest first
    /address/:a/utxo                         unspent outputs of the address
    /tx/:txid                                one transaction, 404 when unknown
    /tx/:txid/hex                            one transaction, as raw hex
    /fee-estimates                           sat/vB per confirmation target
    /blocks/tip/height                       the tip height, as text
    /blocks/tip/hash                         the tip block hash, as text
    /block-height/:height                    the block hash at a height, as text
    /block/:hash/status                      whether a block is on the best chain, and its height
    /block/:hash/txids                       the txids of a block, in block order
    /block/:hash/header                      the 80 byte block header, as hex
    POST /tx                                 a signed transaction's hex; its txid

A Call's reads share its timeout, 10 seconds unless given.
The timeout bounds each whole response, not each socket read, so a server that
sends its status line, headers or body slowly still runs out of time: name
resolution, connect, TLS and every read go through outbound's deadline
sockets. A body over MAX_BODY bytes is
refused. When the timeout runs out during an address read, the history comes
back marked incomplete.

An address read starts with /txs. Servers limit it differently: Blockstream
sends up to 50 mempool transactions and then 25 confirmed, mempool/electrs 50
in all unless its operator set another number, which limits /txs/mempool too
and leaves /txs/chain at its own. So PAGE_SIZE or more confirmed ones are
read as the first chain page, and fewer are read again from /txs/chain: the
server may have cut them. A caller that has seen its server send PAGE_SIZE or
more in one /txs answer says short_is_whole, and then an answer under
PAGE_SIZE in all is the whole history, with no second request. From PAGE_SIZE
mempool transactions on, or when the answer is over MAX_BODY, /txs/mempool
and /txs/chain are read instead. A mempool answer of MEMPOOL_PAGE transactions or
more is paged on through after_txid; a server that cannot page it marks the
history's mempool as possibly incomplete. HTTP 400 is read by its body:
a refused network is WrongNetworkError, an address that does not parse
is InvalidAddressError, an address past the server's limits is OverLimitError, and any
other 400 says no more than its status. Every other failure raises
EsploraError naming the host, a redirect included: the client reads only the host
its URL names, so it follows no redirect. The URL holds no
credentials, since urllib would send them to the resolver as part of the host
name.

Txids and block hashes are checked as 64 lowercase hex before any call, as
addresses are. Esplora's JSON stops here: the parse functions turn each
transaction, status and unspent output into the typed model of
loudpi.fuzz.bitcoin, or refuse it, and Esplora keeps bitcoin.Chain, so no caller
reads a key of that JSON. The client parses no raw hex: tx_hex and
block_header return it checked as hex and nothing more, for PSBTs and
timestamps.

Each Call sends the library's User-Agent unless the caller names its own. A
Call given a bucket, a limit on lookups its caller sets, spends a token for
each fetch and raises BusyError when none is left. Sharing identical reads
between clients and keeping histories between calls are the caller's
(they stay in loudpi).

The class does the I/O and nothing else. What a body means is decided by pure
functions, checked(), refusal(), failure(), the parse_ functions, following(),
mempool_answer() and mempool_following(), which the tests run on recorded
bodies and real exception values. Timeouts, redirects and oversized bodies
need a live server, which the tests do not reach.
"""

import hashlib
import http.client
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Set
from email.message import Message
from typing import IO, Any, Protocol, TypeIs

from .. import ports
from ..bitcoin import Confirmation, Head, History, Tx, TxInput, TxOutput, Unspent, dedupe
from ..events.nip01 import JsonObject, is_count
from ..model import chain, values
from ..model.values import BitcoinAddress, BitcoinNetwork, BlockHash, FuzzError, RefusedError, Txid
from ..network import GENESIS, OWN_BLOCKS, esplora_url
from . import USER_AGENT, outbound

PAGE_SIZE = 25
BUDGET = 10.0
# A page of 25 transactions is well under 1 MB.
MAX_BODY = 4_000_000
CHUNK = 65_536
# The statuses whose body the client reads: 200, and 203, which mempool.space sends
# for /fee-estimates with a header saying the route is deprecated.
OK = (200, 203)

# fullmatch, so a trailing newline that $ would allow is refused too.
ADDRESS = re.compile(r"[a-zA-Z0-9]{14,90}")
HASH = re.compile(r"[0-9a-f]{64}")
HEX = re.compile(r"(?:[0-9a-f]{2})+")
# A block header is 80 bytes.
HEADER_HEX = 160
# A confirmation target of fee-estimates, in blocks.
TARGET = re.compile(r"[1-9][0-9]{0,3}")
# The highest fee rate a fee estimate may name, in sat/vB: every sat there is,
# for one vbyte. A rate near the float limit times a size is infinity, which
# no fee in whole sats can be.
MAX_FEE_RATE = 21_000_000 * 100_000_000

# The client's threshold for a mempool answer that may hold only the first of an
# address's mempool transactions, so the client pages on. It is the default of both
# electrs: mempool/electrs caps /address/:a/txs/mempool at
# --rest-default-max-mempool-txs, which each operator sets (src/rest.rs:1327,
# 50 by src/config.rs:253-256), and Blockstream at MAX_MEMPOOL_TXS
# (src/rest.rs:49). A server set lower is read as whole, as a chain page under
# 25 is the last.
MEMPOOL_PAGE = 50

# The HTTP 400 body, stripped, that means the address parses but is not on
# the server's network: mempool/electrs src/rest.rs:2107, 2111 and 2118, and
# Blockstream's src/rest.rs:1663.
WRONG_NETWORK = "Address on invalid network"

# The HTTP 400 body, stripped, for a string that parses as no address of any
# network, such as one with a mistyped checksum: mempool/electrs sends it
# from From<bitcoin::address::ParseError> at src/rest.rs:2175-2178.
INVALID_ADDRESS = "Invalid Bitcoin address"

# HTTP 400 bodies, stripped, that mean the address passed one of the
# server's limits, with what the client says of each. mempool/electrs raises
# "Too many unspent transaction outputs (>500). Contact support to raise
# limits." at src/new_index/schema.rs:1019 past --utxos-limit, 500 by default
# (src/config.rs:223-226), from src/errors.rs:20, and sends it as a 400 through
# From<errors::Error> at src/rest.rs:2181-2188. Blockstream's "Too many
# unspent outputs" (src/errors.rs:33) comes from src/new_index/query.rs:142
# and schema.rs:1115 and reaches the client as a 400 through From<errors::Error>
# at src/rest.rs:1767-1797. Its "Scripthash history too large to scan"
# (src/errors.rs:38) reaches it through HttpError::lookup at src/rest.rs:1688-1692.
OVER_LIMIT = (
    (
        re.compile(
            r"Too many unspent (?:outputs"
            r"|transaction outputs \(>[0-9]+\)\. Contact support to raise limits\.)"
        ),
        "refused the address: it holds more unspent outputs than the server's limit",
    ),
    (
        re.compile(r"Scripthash history too large to scan"),
        "refused the address: its history is longer than the server's limit",
    ),
)

# The route of the hash of the first block, which tells a server's chain.
FIRST_BLOCK = "/block-height/0"


class BodyTooLargeError(FuzzError):
    """A response body passed MAX_BODY bytes."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hands a 3xx back as an HTTPError, so every read stays on ESPLORA_URL's host.

    The default opener follows up to 10 redirects to any host and scheme, each
    with a fresh timeout, while the client reads only the configured host.
    """

    def http_error_302(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str, headers: Message
    ) -> None:
        # Not redirect_request, which urllib asks only once it has parsed the
        # Location, raising ValueError for one that is no URL.
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def deadline_of(timeout: object) -> float:
    """The monotonic deadline timeout seconds from now; none for urllib's default."""
    if isinstance(timeout, int | float) and not isinstance(timeout, bool):
        return time.monotonic() + timeout
    return math.inf


class BoundedHTTPConnection(outbound.DeadlineWrites, http.client.HTTPConnection):
    """http.client whose whole exchange ends within its timeout, in wall time.

    http.client gives every socket read the full timeout, so a server that
    drips its status line and headers a byte at a time would never time out.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.until = deadline_of(self.timeout)

    def connect(self) -> None:
        self.sock = outbound.connect_within(self.host, self.port, self.until)
        # As HTTPConnection.connect does; typeshed leaves its private names out.
        if self._tunnel_host:  # type: ignore[attr-defined]
            self._tunnel()  # type: ignore[attr-defined]


class BoundedHTTPSConnection(outbound.DeadlineWrites, http.client.HTTPSConnection):
    """TLS to Esplora, the handshake and every read within the timeout."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.until = deadline_of(self.timeout)

    def connect(self) -> None:
        sock = outbound.connect_within(self.host, self.port, self.until)
        self.sock = sock
        # As HTTPSConnection.connect does; typeshed leaves its private names out.
        tunnel: str | None = self._tunnel_host  # type: ignore[attr-defined]
        context: ssl.SSLContext = self._context  # type: ignore[attr-defined]
        try:
            if tunnel:
                self._tunnel()  # type: ignore[attr-defined]
            name = tunnel or self.host
            self.sock = outbound.secure(context, sock, name, self.until)
        except BaseException:
            sock.close()
            raise


class BoundedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(BoundedHTTPConnection, req)


class BoundedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        # HTTPSHandler keeps its context private; typeshed leaves it out.
        context: ssl.SSLContext = self._context  # type: ignore[attr-defined]
        return self.do_open(BoundedHTTPSConnection, req, context=context)


# The one opener: urlopen's handlers without redirects, each connection
# bound by one deadline. Every request is a GET.
OPENER = urllib.request.build_opener(NoRedirect, BoundedHTTPHandler, BoundedHTTPSHandler)


class EsploraError(FuzzError):
    """A chain read failed. The message names the host, never the full URL."""

    def __init__(self, host: str, reason: str):
        super().__init__(f"Esplora at {host} {reason}")
        self.host = host
        self.reason = reason


class WrongChainError(EsploraError):
    """The server's first block, or the later block of OWN_BLOCKS, is not the
    Network's chain's."""


class WrongNetworkError(EsploraError):
    """The server answered HTTP 400 with the body WRONG_NETWORK: the address is
    not on its network."""


class InvalidAddressError(EsploraError):
    """The server answered HTTP 400 with the body INVALID_ADDRESS: the address
    parses as no address of any network."""


class OverLimitError(EsploraError):
    """The server answered HTTP 400 with a body of OVER_LIMIT: the address holds
    more than the server reads for one address. Nothing says its network."""


class OutOfTimeError(EsploraError, values.OutOfTimeError):
    """The 10 second budget ran out before the read finished."""


class OverSizeError(EsploraError):
    """The server sent a body over MAX_BODY."""


class NoMempoolPageError(EsploraError):
    """The server cannot page an address's mempool past its first answer."""


def check_address(address: str) -> str:
    """Return address if it may enter an Esplora URL, else raise RefusedError."""
    if not ADDRESS.fullmatch(address):
        raise RefusedError("an address is 14 to 90 ASCII letters and digits")
    return address


def check_hash(value: str) -> str:
    """Return a txid or block hash if it is 64 lowercase hex, else raise RefusedError."""
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise RefusedError("a txid or block hash is 64 lowercase hex digits")
    return value


def check_height(height: int) -> int:
    """Return a block height if it is a count, else raise RefusedError."""
    if not is_count(height):
        raise RefusedError("a block height is a whole number of at least 0")
    return height


def status_holds(status: object) -> TypeIs[JsonObject]:
    """True if status has the shape of an Esplora status.

    A dict whose confirmed is a bool; confirmed, it holds a block_height
    count, a block_time count when present and a block_hash string when
    present.
    """
    if not isinstance(status, dict) or type(status.get("confirmed")) is not bool:
        return False
    if not status["confirmed"]:
        return True
    if not is_count(status.get("block_height")):
        return False
    if "block_time" in status and not is_count(status["block_time"]):
        return False
    return isinstance(status.get("block_hash", ""), str)


def confirmation_of(status: JsonObject) -> Confirmation | None:
    """The Confirmation of a status status_holds passed, None in the mempool."""
    if not status["confirmed"]:
        return None
    return Confirmation(status["block_height"], status.get("block_hash"), status.get("block_time"))


def output_of(body: object) -> TxOutput | None:
    """The TxOutput of one Esplora output, or None when it has another shape.

    Its value is whole sats; its scriptpubkey and scriptpubkey_address are
    strings when present. An output with no address, such as OP_RETURN or
    bare multisig, has none.
    """
    if not isinstance(body, dict):
        return None
    script, address, sats = (
        body.get("scriptpubkey", ""),
        body.get("scriptpubkey_address", ""),
        body.get("value"),
    )
    if not isinstance(script, str) or not isinstance(address, str) or not is_count(sats):
        return None
    return TxOutput(script, address or None, sats)


def input_of(body: object) -> TxInput | None:
    """The TxInput of one Esplora input, or None when it has another shape.

    A coinbase input spends no outpoint; any other names a txid and an
    output index. The prevout, when present, is null or an output.
    """
    if not isinstance(body, dict):
        return None
    given = body.get("prevout")
    spent = None if given is None else output_of(given)
    if given is not None and spent is None:
        return None
    if body.get("is_coinbase") is True:
        return TxInput(None, spent)
    txid, index = body.get("txid"), body.get("vout")
    if not isinstance(txid, str) or HASH.fullmatch(txid) is None or not is_count(index):
        return None
    return TxInput((txid, index), spent)


def transaction_of(body: object) -> Tx | None:
    """The Tx of one Esplora transaction, or None when it has another shape.

    A 64 hex digit txid, a status as status_holds checks it, and vin and
    vout lists of inputs and outputs, each absent for none.
    """
    if not isinstance(body, dict) or not isinstance(body.get("txid"), str):
        return None
    if not HASH.fullmatch(body["txid"]):
        return None
    status, vin, vout = body.get("status"), body.get("vin", []), body.get("vout", [])
    if not status_holds(status) or not isinstance(vin, list) or not isinstance(vout, list):
        return None
    inputs = [input_of(item) for item in vin]
    outputs = [output_of(item) for item in vout]
    if any(item is None for item in inputs) or any(item is None for item in outputs):
        return None
    return Tx(
        body["txid"],
        tuple(item for item in inputs if item is not None),
        tuple(item for item in outputs if item is not None),
        confirmation_of(status),
    )


def unspent_of(body: object) -> Unspent | None:
    """The Unspent of one /address/:a/utxo entry, or None when it has another shape.

    A 64 hex digit txid, a vout count, a value count and a status as in
    transaction_of.
    """
    if not isinstance(body, dict) or not isinstance(body.get("txid"), str):
        return None
    if not HASH.fullmatch(body["txid"]):
        return None
    if not is_count(body.get("vout")) or not is_count(body.get("value")):
        return None
    if not status_holds(body.get("status")):
        return None
    return Unspent(body["txid"], body["vout"], body["value"], confirmation_of(body["status"]))


def request(url: str, user_agent: str, data: bytes | None = None) -> urllib.request.Request:
    """A request the client sends to Esplora: a GET with no body, or the POST
    of a transaction's hex to /tx."""
    headers = {"Accept": "application/json, text/plain", "User-Agent": user_agent}
    if data is not None:
        headers["Content-Type"] = "text/plain"
    method = "GET" if data is None else "POST"
    return urllib.request.Request(url, data=data, headers=headers, method=method)


def fetch_url(
    url: str, timeout: float, user_agent: str = USER_AGENT, data: bytes | None = None
) -> tuple[int, bytes]:
    """One GET, or POST with data, through urllib.request, whole within
    timeout seconds.

    The connection's sockets wait at most until the deadline in every read,
    the status line and headers included, and the body is read in chunks
    against the same deadline. Name resolution is bounded too.
    Raises OSError, TimeoutError, urllib.error.URLError or
    http.client.HTTPException when no whole answer arrives, and BodyTooLargeError
    when the body passes MAX_BODY.
    """
    deadline = time.monotonic() + timeout
    try:
        with OPENER.open(request(url, user_agent, data), timeout=timeout) as response:
            return response.status, read_body(response, deadline)
    except urllib.error.HTTPError as error:
        with error:
            return error.code, read_body(error, deadline)


def read_body(stream: http.client.HTTPResponse | urllib.error.HTTPError, deadline: float) -> bytes:
    """At most MAX_BODY bytes of a response, read before the monotonic deadline.

    Raises TimeoutError past the deadline, BodyTooLargeError over MAX_BODY and
    http.client.IncompleteRead when the connection closes before the
    Content-Length is read, since a cut tip height still reads as a number.
    """
    chunks: list[bytes] = []
    size = 0
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the body did not arrive within the time budget")
        bound_next_read(stream, left)
        chunk = stream.read1(CHUNK)
        if not chunk:
            missing = unread(stream)
            if missing:
                raise http.client.IncompleteRead(b"".join(chunks), missing)
            return b"".join(chunks)
        size += len(chunk)
        if size > MAX_BODY:
            raise BodyTooLargeError(f"the body passed {MAX_BODY} bytes")
        chunks.append(chunk)


def unread(stream: object) -> int:
    """Bytes of the Content-Length not read yet, 0 when the length is unknown."""
    response = getattr(stream, "fp", None) if isinstance(stream, urllib.error.HTTPError) else stream
    left = getattr(response, "length", None)
    return left if type(left) is int and left > 0 else 0


def bound_next_read(stream: object, seconds: float) -> None:
    """Let the next socket read wait at most seconds.

    urllib exposes the socket only through private attributes of http.client,
    so a stream without them keeps the timeout it was opened with.
    """
    response = getattr(stream, "fp", None) if isinstance(stream, urllib.error.HTTPError) else stream
    raw = getattr(getattr(response, "fp", None), "raw", None)
    sock = getattr(raw, "_sock", None)
    if sock is not None:
        sock.settimeout(seconds)


def host_of(base_url: str) -> str:
    """Host and port of a base URL without a path, once network.esplora_url
    takes it; else RefusedError, a ValueError."""
    parts = urllib.parse.urlsplit(esplora_url(base_url))
    host = parts.hostname or ""  # esplora_url refuses a URL with no host
    return host if parts.port is None else f"{host}:{parts.port}"


def checked(host: str, status: int, body: bytes) -> bytes:
    """The body of a 200 or 203 answer. Any other status raises EsploraError naming host.

    HTTP 203 is a 200 whose body the server marked: mempool.space answers
    /fee-estimates with it since it called the route deprecated, and its
    body is the fee estimates.
    HTTP 400 is read by its body (see refusal). A 3xx is refused, since the client
    reads only the host ESPLORA_URL names.
    """
    if status == 400 and (refused := refusal(host, body)) is not None:
        raise refused
    if 300 <= status < 400:
        raise EsploraError(host, f"answered HTTP {status}, a redirect this client does not follow")
    if status not in OK:
        raise EsploraError(host, f"answered HTTP {status}")
    return body


def refusal(host: str, body: bytes) -> EsploraError | None:
    """What an HTTP 400 body means: WrongNetworkError, InvalidAddressError, OverLimitError, or
    None for a body the client does not know, which is no wrong-network note.

    Only the known bodies are matched, and the error carries the client's own words
    for them, never the server's text.
    """
    text = body.decode("utf-8", "replace").strip()
    if text == WRONG_NETWORK:
        return WrongNetworkError(host, "refused the address: it is on another network")
    if text == INVALID_ADDRESS:
        return InvalidAddressError(host, "refused the address: it is not a valid address")
    for pattern, reason in OVER_LIMIT:
        if pattern.fullmatch(text):
            return OverLimitError(host, reason)
    return None


def mempool_answer(host: str, status: int, body: bytes) -> list[Tx]:
    """The transactions of an /address/:a/txs?after_txid= answer.

    A 404 means the server has no such route. mempool/electrs answers 422
    "after_txid not found" when the txid left the mempool unconfirmed
    (src/rest.rs:1003-1006). Either raises NoMempoolPageError.
    """
    if status in (404, 422):
        raise NoMempoolPageError(host, f"answered HTTP {status} to a mempool page")
    return parse_transactions(host, checked(host, status, body))


def mempool_following(
    host: str, subject: str, page: list[Tx], seen: set[str]
) -> tuple[list[Tx], str | None]:
    """The mempool transactions of page, and the path of the page after it, or
    None when page holds the last.

    subject is /address/:a or /scripthash/:h. page is the answer of
    subject/txs/mempool, or of subject/txs?after_txid=, where mempool/electrs sends the mempool
    transactions after that txid and fills the rest with confirmed ones
    (src/rest.rs:960-1040, src/new_index/mempool.rs:161-176). A page with a
    confirmed transaction, or with fewer than MEMPOOL_PAGE, is the last. A
    txid already seen means the server ignores after_txid, as Blockstream
    does: it raises NoMempoolPageError. seen gains the txids.
    """
    rows = []
    for tx in page:
        if tx.confirmed:
            break
        rows.append(tx)
    if any(tx.txid in seen for tx in rows):
        raise NoMempoolPageError(host, "sent a mempool page it had already sent")
    seen.update(tx.txid for tx in rows)
    if len(rows) < len(page) or len(rows) < MEMPOOL_PAGE:
        return rows, None
    return rows, f"{subject}/txs?after_txid={rows[-1].txid}"


def newest_page(
    txs: list[Tx], short_is_whole: bool = False
) -> tuple[list[Tx], list[Tx] | None] | None:
    """The mempool transactions of txs, an answer of /txs, and the confirmed
    ones when they stand for the first chain page, else None in their place:
    /txs/chain says it. None when txs cannot stand for the mempool either:
    PAGE_SIZE or more unconfirmed ones, or one after a confirmed one.

    PAGE_SIZE confirmed ones or more hold a whole chain page. Fewer are the
    last page only when short_is_whole and the answer is under PAGE_SIZE in
    all: a server set to send fewer would have cut them.
    """
    count = next((n for n, tx in enumerate(txs) if tx.confirmed), len(txs))
    pool, confirmed = txs[:count], txs[count:]
    if count >= PAGE_SIZE or not all(tx.confirmed for tx in confirmed):
        return None
    if len(confirmed) >= PAGE_SIZE or (short_is_whole and len(txs) < PAGE_SIZE):
        return pool, confirmed
    return pool, None


def parse_text(host: str, body: bytes) -> str:
    """A text route's body, stripped. A body that is not ASCII raises EsploraError."""
    try:
        return body.decode("ascii").strip()
    except UnicodeDecodeError:
        raise EsploraError(host, "sent a body that is not ASCII text") from None


def parse_height(host: str, text: str) -> int:
    """The tip height from /blocks/tip/height, which must be decimal digits."""
    if not text.isascii() or not text.isdigit() or len(text) > 12:
        raise EsploraError(host, "sent a tip height that is not a number")
    return int(text)


def check_chain(host: str, text: str, chain: BitcoinNetwork) -> None:
    """Nothing when text, the body of /block-height/0, is the first block of
    chain; else WrongChainError naming the chain the server serves, or
    EsploraError when text is no block hash."""
    first = parse_hash(host, text)
    if first == GENESIS[chain]:
        return
    served = next((name for name, block in GENESIS.items() if block == first), None)
    raise WrongChainError(host, f"serves {served or 'an unknown chain'}, not {chain}")


def check_own_block(host: str, text: str, chain: BitcoinNetwork) -> None:
    """Nothing when text, the body of /block-height at the height OWN_BLOCKS
    names for chain, is that block; else WrongChainError."""
    height, block, other = OWN_BLOCKS[chain]
    if parse_hash(host, text) != block:
        raise WrongChainError(host, f"has another block {height} than {chain}: it serves {other}")


def parse_transactions(host: str, body: bytes) -> list[Tx]:
    """A JSON list of transactions, each as a Tx."""
    found = parse_json(host, body)
    txs = [transaction_of(tx) for tx in found] if isinstance(found, list) else [None]
    if not all(txs):
        raise EsploraError(host, "sent a malformed transaction list")
    return [tx for tx in txs if tx is not None]


def parse_json(host: str, body: bytes) -> object:
    try:
        return json.loads(body)
    # JSONDecodeError and UnicodeDecodeError alike, and a body nested too deep.
    except ValueError, RecursionError:
        raise EsploraError(host, "sent a body that is not JSON") from None


def parse_transaction(host: str, body: bytes) -> Tx:
    """One transaction from /tx/:txid, as a Tx."""
    tx = transaction_of(parse_json(host, body))
    if tx is None:
        raise EsploraError(host, "sent a malformed transaction")
    return tx


def parse_utxos(host: str, body: bytes) -> list[Unspent]:
    """The unspent outputs from /address/:a/utxo, each as an Unspent."""
    found = parse_json(host, body)
    utxos = [unspent_of(utxo) for utxo in found] if isinstance(found, list) else [None]
    if not all(utxos):
        raise EsploraError(host, "sent a malformed unspent output list")
    return [utxo for utxo in utxos if utxo is not None]


def parse_fee_estimates(host: str, body: bytes) -> dict[int, float]:
    """Confirmation target in blocks to fee rate in sat/vB, from /fee-estimates.

    A server with no estimate yet, such as a young regtest node, sends {}.
    A rate over MAX_FEE_RATE is malformed.
    """
    found = parse_json(host, body)
    if not isinstance(found, dict) or not all(
        isinstance(target, str)
        and TARGET.fullmatch(target)
        and type(rate) in (int, float)
        and 0 <= rate <= MAX_FEE_RATE
        for target, rate in found.items()
    ):
        raise EsploraError(host, "sent malformed fee estimates")
    return {
        int(target): float(rate) for target, rate in sorted(found.items(), key=lambda i: int(i[0]))
    }


def parse_hash(host: str, text: str) -> str:
    """A txid or block hash from a text route, which must be 64 lowercase hex."""
    if not HASH.fullmatch(text):
        raise EsploraError(host, "sent a hash that is not 64 hex digits")
    return text


def parse_block_status(host: str, body: bytes) -> int | None:
    """The height from /block/:hash/status when in_best_chain is true, else None.

    electrs gives in_best_chain false, with height null, for a block off its
    best chain and for one it never saw alike."""
    found = parse_json(host, body)
    if not isinstance(found, dict) or type(found.get("in_best_chain")) is not bool:
        raise EsploraError(host, "sent a malformed block status")
    if not found["in_best_chain"]:
        return None
    height = found.get("height")
    if not is_count(height):
        raise EsploraError(host, "sent a block status on the best chain with no height")
    return height


def parse_txids(host: str, body: bytes) -> list[str]:
    """The txids of a block from /block/:hash/txids, in block order."""
    txids = parse_json(host, body)
    if (
        not isinstance(txids, list)
        or not txids
        or not all(isinstance(txid, str) and HASH.fullmatch(txid) for txid in txids)
    ):
        raise EsploraError(host, "sent a malformed txid list")
    return txids


def parse_hex(host: str, text: str, size: int | None = None) -> str:
    """Raw hex from /tx/:txid/hex or /block/:hash/header, lowercase, whole bytes.

    size, when given, is the exact number of hex digits.
    """
    if not HEX.fullmatch(text) or (size is not None and len(text) != size):
        raise EsploraError(host, "sent a body that is not raw hex")
    return text


def following(host: str, subject: str, page: list[Tx], seen: set[str]) -> str | None:
    """The path of the chain page after page, or None when page is the last.

    A page under 25 transactions is the last. A full page ends on a txid that
    names the next page; one already paged from means the server ignores the
    last_seen_txid segment, so the history cannot be read whole and the read
    fails. seen gains the txid.
    """
    if len(page) < PAGE_SIZE:
        return None
    last_seen_txid = page[-1].txid
    if last_seen_txid in seen:
        raise EsploraError(host, "sent a chain page it had already sent")
    seen.add(last_seen_txid)
    return f"{subject}/txs/chain/{last_seen_txid}"


def failure(host: str, error: BaseException) -> EsploraError:
    """The EsploraError naming host for an error fetch_url raised.

    A timeout, also one urllib wraps in URLError, is OutOfTimeError, so a history
    read comes back incomplete instead of failing.
    """
    if isinstance(error, TimeoutError):
        return OutOfTimeError(host, "did not answer within the time budget")
    if isinstance(error, BodyTooLargeError):
        return OverSizeError(host, "sent a body over the size limit")
    if isinstance(error, http.client.HTTPException):
        return EsploraError(host, f"sent a broken HTTP answer: {type(error).__name__}")
    if isinstance(error, urllib.error.URLError):
        if isinstance(error.reason, TimeoutError):
            return OutOfTimeError(host, "did not answer within the time budget")
        return EsploraError(host, f"could not be reached: {error.reason}")
    return EsploraError(host, f"could not be reached: {error}")


class Bucket(Protocol):
    """A limit on lookups the caller sets: take() spends one token and
    returns 0, or the seconds to wait for the next."""

    per_minute: int

    def take(self, now: float) -> float: ...


class BusyError(EsploraError):
    """A client found no token left in its bucket for one more lookup."""


class Call:
    """The reads of one call to an Esplora server, within one timeout.

    The timeout starts when the call is made. Given a chain, the first read
    that asks the server, whichever it is, checks first that the server's
    first block is that chain's (check_chain); with none the caller checks
    it, as fuzz.Client does before its first chain call. Every read is one
    real GET through fetch_url; the pure functions above decide what its body
    means. A call given a bucket spends a token for each fetch.
    """

    def __init__(
        self,
        url: str,
        timeout: float = BUDGET,
        *,
        chain: BitcoinNetwork | None = None,
        bucket: Bucket | None = None,
        user_agent: str = USER_AGENT,
        short_is_whole: bool = False,
    ) -> None:
        self.host = host_of(url)
        self.base_url = url.rstrip("/")
        self.chain = chain
        # Whether the server's first block was read and is the chain's.
        self.chain_checked = chain is None
        self.deadline = time.monotonic() + timeout
        # The call's lookups spend from bucket; None spends nothing.
        self.bucket = bucket
        self.user_agent = user_agent
        # The server was seen to send PAGE_SIZE or more in one /txs answer.
        self.short_is_whole = short_is_whole

    def tip_height(self) -> int:
        """The height of the newest block."""
        self.tip = parse_height(self.host, self.text("/blocks/tip/height"))
        return self.tip

    def tip_hash(self) -> str:
        """The hash of the newest block."""
        return parse_hash(self.host, self.text("/blocks/tip/hash"))

    def block_hash(self, height: int) -> str:
        """The hash of the block at height. A height past the tip raises EsploraError."""
        check_height(height)
        return parse_hash(self.host, self.text(f"/block-height/{height}"))

    def best_height(self, block_hash: str) -> int | None:
        """The height of a block on the best chain, or None when it is not on
        it. holds_block tells a block off the best chain from an unknown one."""
        check_hash(block_hash)
        return parse_block_status(self.host, self.get(f"/block/{block_hash}/status"))

    def holds_block(self, block_hash: str) -> bool:
        """True when the server has the block's txids, on its best chain or
        off it, False when it answers 404. electrs keeps the txids of a block
        a reorg took off its best chain."""
        check_hash(block_hash)
        status, body = self.answer(f"/block/{block_hash}/txids")
        if status == 404:
            return False
        parse_txids(self.host, checked(self.host, status, body))
        return True

    def block_txids(self, block_hash: str) -> list[str]:
        """The txids of a block, coinbase first, in block order."""
        check_hash(block_hash)
        return parse_txids(self.host, self.get(f"/block/{block_hash}/txids"))

    def block_header(self, block_hash: str) -> str:
        """The 80 byte header of a block, as 160 hex digits."""
        check_hash(block_hash)
        text = self.text(f"/block/{block_hash}/header")
        return parse_hex(self.host, text, HEADER_HEX)

    def tx(self, txid: str) -> Tx | None:
        """One transaction, confirmed or in the mempool, or None when the server knows none."""
        check_hash(txid)
        status, body = self.answer(f"/tx/{txid}")
        if status == 404:
            return None
        found = parse_transaction(self.host, checked(self.host, status, body))
        if found.txid != txid:
            raise EsploraError(self.host, f"sent another transaction for {txid}")
        return found

    def tx_hex(self, txid: str) -> str:
        """One transaction as raw hex. An unknown txid raises EsploraError."""
        check_hash(txid)
        return parse_hex(self.host, self.text(f"/tx/{txid}/hex"))

    def utxos(self, address: str) -> list[Unspent]:
        """The unspent outputs of an address, mempool ones with confirmed false."""
        check_address(address)
        return parse_utxos(self.host, self.get(f"/address/{address}/utxo"))

    def fee_estimates(self) -> dict[int, float]:
        """Confirmation target in blocks to fee rate in sat/vB."""
        return parse_fee_estimates(self.host, self.get("/fee-estimates"))

    def history(self, address: str) -> History:
        """Every transaction of an address, deduped by txid: the newest with
        one request (see newest), then chain pages until one holds under 25
        (see following). When the timeout runs out, returns what was read,
        marked incomplete."""
        check_address(address)
        return self.history_of(f"/address/{address}", address)

    def history_of(self, subject: str, address: str) -> History:
        """The history of subject, /address/:a or /scripthash/:h, named address."""
        txs: list[Tx] = []
        pool = False
        try:
            pool, page = self.newest(subject, txs)
            path: str | None = f"{subject}/txs/chain"
            seen: set[str] = set()
            while path is not None:
                if page is None:
                    page = self.transactions(path)
                txs += page
                path = following(self.host, subject, page, seen)
                page = None
        except OutOfTimeError:
            return History(address, tuple(dedupe(txs)), False, pool)
        return History(address, tuple(dedupe(txs)), True, pool)

    def head(self, address: str, kept: History | None) -> Head:
        """The newest part of an address's history, to bring kept up to date
        with kept_up: the mempool, then chain pages, newest first, until a
        full page holds a confirmed transaction of kept or a page is the
        last. With no kept copy every page is read. No cache: the caller
        keeps what it reads. When the budget runs out, returns what was
        read, marked incomplete.
        """
        check_address(address)
        known = {tx.txid for tx in (kept.txs if kept else ()) if tx.confirmed}
        return self.head_of(f"/address/{address}", address, known)

    def head_of(self, subject: str, address: str, known: Set[str]) -> Head:
        """The head of subject, /address/:a or /scripthash/:h, named
        address, read until a full chain page holds a txid of known, the
        confirmed transactions the caller keeps."""
        pool: list[Tx] = []
        chain: list[Tx] = []
        whole_pool = False
        try:
            whole_pool, page = self.newest(subject, pool)
            path: str | None = f"{subject}/txs/chain"
            seen: set[str] = set()
            while path is not None:
                if page is None:
                    page = self.transactions(path)
                chain += page
                if len(page) >= PAGE_SIZE and any(tx.txid in known for tx in page):
                    return Head(address, tuple(pool), tuple(chain), False, True, whole_pool)
                path = following(self.host, subject, page, seen)
                page = None
        except OutOfTimeError:
            return Head(address, tuple(pool), tuple(chain), False, False, whole_pool)
        return Head(address, tuple(pool), tuple(chain), True, True, whole_pool)

    def newest(self, subject: str, pool: list[Tx]) -> tuple[bool, list[Tx] | None]:
        """Add the mempool transactions of subject to pool. Returns whether
        they are all of them, as read_mempool, and the first chain page when
        the same answer held it (see newest_page)."""
        try:
            found = newest_page(self.transactions(f"{subject}/txs"), self.short_is_whole)
        except OverSizeError:
            found = None
        if found is None:
            return self.read_mempool(subject, pool), None
        pool += found[0]
        return True, found[1]

    def read_mempool(self, subject: str, txs: list[Tx]) -> bool:
        """Add the mempool transactions of subject, /address/:a or
        /scripthash/:h, to txs, paged (see
        mempool_following). False when the server could not page past a
        full answer.

        A block that confirms the last txid between two pages makes the next
        answer start in the chain, so the mempool transactions after it wait
        for the next read.
        """
        seen: set[str] = set()
        page = self.transactions(f"{subject}/txs/mempool")
        try:
            while True:
                rows, path = mempool_following(self.host, subject, page, seen)
                txs += rows
                if path is None:
                    return True
                page = mempool_answer(self.host, *self.answer(path))
        except NoMempoolPageError:
            return False

    def transactions(self, path: str) -> list[Tx]:
        return parse_transactions(self.host, self.get(path))

    def text(self, path: str) -> str:
        return parse_text(self.host, self.get(path))

    def get(self, path: str) -> bytes:
        """The body of one GET within what is left of the budget."""
        return checked(self.host, *self.answer(path))

    def answer(self, path: str) -> tuple[int, bytes]:
        """Status and body of one GET within what is left of the budget, once
        the server's chain is the Network's."""
        if not self.chain_checked and self.chain is not None:
            first = parse_text(self.host, checked(self.host, *self._fetch(FIRST_BLOCK)))
            check_chain(self.host, first, self.chain)
            if self.chain in OWN_BLOCKS:
                later = f"/block-height/{OWN_BLOCKS[self.chain][0]}"
                text = parse_text(self.host, checked(self.host, *self._fetch(later)))
                check_own_block(self.host, text, self.chain)
            self.chain_checked = True
        return self._fetch(path)

    def post(self, path: str, data: bytes) -> bytes:
        """The body of one POST within what is left of the timeout, once the
        server's chain is checked as answer() checks it."""
        if not self.chain_checked and self.chain is not None:
            self.answer(FIRST_BLOCK)
        return checked(self.host, *self._fetch(path, data))

    def _fetch(self, path: str, data: bytes | None = None) -> tuple[int, bytes]:
        """Status and body of one GET, or POST with data, within what is left of
        the timeout, with no chain check: private, so a read reaches the
        server through answer() or post() alone."""
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise OutOfTimeError(self.host, "did not answer within the time budget")
        self.spend()
        try:
            return fetch_url(self.base_url + path, remaining, self.user_agent, data)
        except (BodyTooLargeError, http.client.HTTPException, OSError) as error:
            raise failure(self.host, error) from None

    def spend(self) -> None:
        """One token of the bucket for a fetch this client starts, or BusyError."""
        if self.bucket is None:
            return
        wait = self.bucket.take(time.monotonic())
        if wait:
            raise BusyError(
                self.host,
                f"is asked at most {self.bucket.per_minute} times a minute;"
                f" try again in {max(1, math.ceil(wait))} s",
            )


class Esplora:
    """An Esplora server as the chain server of fuzz.Client, a ChainSource:
    fuzz.Esplora(url). Each call reads within its own timeout through a Call.

    The ChainSource reads a Bitcoin address by its output script, through
    the /scripthash routes, so the adapter needs no network: fuzz.Client
    checks the server's genesis against its chain before its first chain
    call. The rest of a Call's surface stays for a caller's direct reads,
    through call(), which checks the genesis itself when given a chain.
    """

    def __init__(
        self,
        url: str,
        *,
        bucket: Bucket | None = None,
        user_agent: str | None = None,
        short_is_whole: bool = False,
    ) -> None:
        self.url = esplora_url(url)
        self.host = host_of(url)
        self.bucket = bucket
        self._user_agent = user_agent
        self.short_is_whole = short_is_whole

    @property
    def user_agent(self) -> str:
        """The User-Agent sent: the one given, else loudpi-fuzz and its version."""
        return self._user_agent or USER_AGENT

    def named(self, user_agent: str) -> Esplora:
        """This server under user_agent when it was given none, else itself:
        fuzz.Client gives an Esplora its own user_agent so."""
        if self._user_agent is not None:
            return self
        return Esplora(
            self.url,
            bucket=self.bucket,
            user_agent=user_agent,
            short_is_whole=self.short_is_whole,
        )

    def call(self, timeout: float, chain: BitcoinNetwork | None = None) -> Call:
        """One call's reads, within timeout seconds, the genesis checked first
        when chain is given."""
        return Call(
            self.url,
            timeout,
            chain=chain,
            bucket=self.bucket,
            user_agent=self.user_agent,
            short_is_whole=self.short_is_whole,
        )

    def genesis(self, timeout: float) -> BlockHash:
        return BlockHash(self.call(timeout).block_hash(0))

    def tip(self, timeout: float) -> BlockHash:
        return BlockHash(self.call(timeout).tip_hash())

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool:
        return self.call(timeout).best_height(block) is not None

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> ports.History:
        """The transactions of address. A transaction the model cannot read,
        one whose spent outputs the server did not give among them, is left
        out, and the history is then incomplete. tip is not read: the server
        answers for its own best chain."""
        found = self.call(timeout).history_of(scripthash_path(address), scripthash(address))
        read = [chain_tx(tx) for tx in found.txs]
        kept = tuple(tx for tx in read if tx is not None)
        return ports.History(kept, found.complete and len(kept) == len(read))

    def head(
        self, address: BitcoinAddress, kept: ports.History | None, timeout: float
    ) -> ports.Head:
        """The newest part of address's history, read until a full chain page
        holds a transaction kept holds in a block. A transaction the model
        cannot read is left out, and the head is then incomplete, as in
        history. Whether the server paged the whole mempool is dropped, as
        history drops it: the next read reads the mempool again."""
        txs = kept.transactions if kept else ()
        known = {tx.transaction.txid for tx in txs if tx.block is not None}
        found = self.call(timeout).head_of(scripthash_path(address), scripthash(address), known)
        pool = [chain_tx(tx) for tx in found.mempool]
        confirmed = [chain_tx(tx) for tx in found.confirmed]
        return ports.Head(
            tuple(tx for tx in pool if tx is not None),
            tuple(tx for tx in confirmed if tx is not None),
            found.whole,
            found.complete and None not in pool and None not in confirmed,
        )

    def transaction(self, txid: Txid, timeout: float) -> ports.ChainTx | None:
        found = self.call(timeout).tx(txid)
        return None if found is None else chain_tx(found)

    def header(self, block: BlockHash, timeout: float) -> bytes:
        """The 80 byte header of block; EsploraError for one that does not
        hash to it."""
        found = bytes.fromhex(self.call(timeout).block_header(block))
        if hashlib.sha256(hashlib.sha256(found).digest()).digest()[::-1].hex() != block:
            raise EsploraError(self.host, f"sent a header that is not block {block}'s")
        return found

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        """Sends a signed transaction; its txid, as the server says it. The
        server's first block is read first, and a mainnet server is sent to
        only with live=True, so no caller, fuzz.Client or a direct one,
        spends real bitcoin by a mistyped URL."""
        call = self.call(timeout)
        if call.block_hash(0) == GENESIS["main"] and not live:
            raise RefusedError("a broadcast to mainnet is sent only with live=True")
        return Txid(
            parse_hash(self.host, parse_text(self.host, call.post("/tx", raw.hex().encode())))
        )


def scripthash(address: BitcoinAddress) -> str:
    """The scripthash of an output script as Esplora's routes name it: its
    SHA-256 in hex, not reversed as the Electrum protocol names it. Esplora
    answers a reversed one with an empty history, not an error."""
    return hashlib.sha256(address).hexdigest()


def scripthash_path(address: BitcoinAddress) -> str:
    return f"/scripthash/{scripthash(address)}"


def chain_tx(tx: Tx) -> ports.ChainTx | None:
    """The ChainTx of an Esplora transaction, or None when the model cannot
    read it."""
    try:
        transaction = chain.read(tx)
    except RefusedError:
        return None
    at = tx.confirmation
    if at is None or at.block_hash is None:
        return ports.ChainTx(transaction, None)
    return ports.ChainTx(transaction, BlockHash(at.block_hash), at.height, at.time)
