"""The only HTTP client for hosts that events name, and the guard on every such host.

Relay URLs, NIP-05 domains and other URLs come from events,
so a hostile event could aim the client at an internal host. Every host an event
names passes the guard first:

- the scheme is wss for a relay and https for HTTP;
- the URL carries no user or password;
- its port is not one of the Fetch standard's bad ports (BAD_PORTS),
  loopback included;
- every address the name resolves to is global: no loopback, private,
  link-local, shared, reserved, multicast or unspecified address, an IPv4
  address mapped into IPv6 included. An IPv6 address is in 2000::/3, or
  under NAT64's 64:ff9b::/96 around a global IPv4 address.

With loopback admitted, as a local test setup may admit it, a host whose addresses are all
loopback passes too, and on such a host ws and http are admitted. A name
that resolves to one global and one loopback address is refused either way.

public(host) resolves and returns the one checked address. Callers connect
to that address, never to the name again, so a DNS answer cannot switch
addresses between the check and the connect. The relay adapter checks each
relay this way, and nostr-sdk connects through a proxy that knows only the
addresses checked here (adapters/_pinned.py). fetch() is the HTTP client, through
http.client to the checked address, with TLS checked against the name, no
redirects followed, a byte limit and one deadline for the whole exchange.
Each fetch sends the User-Agent its caller names, since the core names no
client of its own.

The deadline holds in wall time. http.client reads a status line and up to
100 header lines with a fresh socket timeout for every read, so a server
that drips bytes would hold a plain timeout open without bound. Name
resolution runs in a thread waited on until the deadline, and the socket
of a fetch is a DeadlineSocket, or a DeadlineSSLSocket over TLS, which sets
its timeout to the time left before every read, write and handshake.
esplora.py connects through connect_within() and secure() for the same
bound.

RefusedError and FetchError messages may be shown to anyone a client serves, so
they carry only what the URL itself says. What the resolver or the network said,
a resolved address, an OS or TLS error, goes to the log at warning level,
and every host that resolves badly or not at all gets one fixed reason, so
the client is no DNS oracle for the network it runs in.

esplora.py stays the only chain client, and relays the caller passes, its
own configuration, need no guard. This module imports nothing of the program
that uses it.
"""

import http.client
import ipaddress
import logging
import math
import socket
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, cast
from urllib.parse import urlsplit

from ..model import values
from ..model.values import FuzzError, RefusedError

# Ports a scheme names when the URL names none.
PORTS = {"ws": 80, "wss": 443, "http": 80, "https": 443}
# The WHATWG Fetch standard's bad ports (section 2.9, port blocking), which
# browsers refuse: ports of other protocols, such as SSH and SMTP.
# https://fetch.spec.whatwg.org/#port-blocking
BAD_PORTS = frozenset(
    (
        0,
        1,
        7,
        9,
        11,
        13,
        15,
        17,
        19,
        20,
        21,
        22,
        23,
        25,
        37,
        42,
        43,
        53,
        69,
        77,
        79,
        87,
        95,
        101,
        102,
        103,
        104,
        109,
        110,
        111,
        113,
        115,
        117,
        119,
        123,
        135,
        137,
        139,
        143,
        161,
        179,
        389,
        427,
        465,
        512,
        513,
        514,
        515,
        526,
        530,
        531,
        532,
        540,
        548,
        554,
        556,
        563,
        587,
        601,
        636,
        989,
        990,
        993,
        995,
        1719,
        1720,
        1723,
        2049,
        3659,
        4045,
        4190,
        5060,
        5061,
        6000,
        6566,
        6665,
        6666,
        6667,
        6668,
        6669,
        6679,
        6697,
        10080,
    )
)
# Schemes admitted on public hosts, and on loopback hosts when loopback is admitted.
RELAY_SCHEMES = ("wss",)
HTTP_SCHEMES = ("https",)
LOOPBACK_SCHEMES = {"wss": "ws", "https": "http"}
# What a fetch may take when the caller names nothing else.
LIMIT = 256 * 1024
DEADLINE = 5.0
# The client only reads: no request carries a body.
# GET and HEAD read; PUT and DELETE are Blossom's upload and delete (BUD-02).
METHODS = ("GET", "HEAD", "PUT", "DELETE")
# The one reason shown for a host the guard refuses after resolving.
NOT_PUBLIC = "is not a public host"
# The one reason shown for an exchange that failed after the guard.
NO_ANSWER = "gave no usable answer"

logger = logging.getLogger(__name__)


class FetchError(FuzzError):
    """A fetch that passed the guard failed: no answer, a cut body or too many bytes."""


class TooLargeError(FetchError):
    """The body is longer than the fetch's limit."""


class OutOfTimeError(FetchError, values.OutOfTimeError):
    """The deadline passed before the answer was read."""


@dataclass(frozen=True)
class Target:
    """A URL that passed the guard, with the address to connect to."""

    url: str
    scheme: str
    host: str
    port: int
    # Path and query, as the request line carries them.
    path: str
    # The checked address, and every address the name resolved to, each
    # checked; both empty until resolved.
    address: str = ""
    addresses: tuple[str, ...] = ()


@dataclass(frozen=True)
class Response:
    """One HTTP answer. A redirect is an answer too: the client follows none."""

    status: int
    headers: dict[str, str]
    body: bytes
    url: str


# An address getaddrinfo or a literal gives.
type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
# One answer of getaddrinfo: family, kind, protocol, canonical name, address.
type AddressInfo = tuple[
    socket.AddressFamily,
    socket.SocketKind,
    int,
    str,
    tuple[str, int] | tuple[str, int, int, int] | tuple[int, bytes],
]


# The one block IPv6 global unicast addresses are allocated from.
GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
# NAT64's well-known prefix (RFC 6052): a translator connects to the IPv4
# address in the last 32 bits.
NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
# 6to4's relay anycast, deprecated (RFC 7526).
RELAY_ANYCAST = ipaddress.IPv4Network("192.88.99.0/24")


def unwrapped(address: IPAddress) -> IPAddress:
    """The IPv4 address inside an IPv4-mapped IPv6 address, else the address itself."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def parse_address(text: str) -> IPAddress:
    """An address from getaddrinfo, its IPv6 scope id dropped. Raises ValueError."""
    return unwrapped(ipaddress.ip_address(text.partition("%")[0]))


def is_global(text: str) -> bool:
    """True if the address is a global unicast address."""
    try:
        address = parse_address(text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address in NAT64:
            address = ipaddress.IPv4Address(address.packed[-4:])
        elif address not in GLOBAL_UNICAST:
            return False
    if address in RELAY_ANYCAST:
        return False
    return address.is_global and not address.is_multicast


def is_loopback(text: str) -> bool:
    try:
        return parse_address(text).is_loopback
    except ValueError:
        return False


def checked(host: str, addresses: list[str], loopback: bool = False) -> str:
    """The first address when every address passes, else RefusedError. Pure.

    loopback admits a host whose addresses are all loopback.
    """
    if not addresses:
        logger.warning("guard: %r resolves to no address", host)
        raise RefusedError(f"{host} {NOT_PUBLIC}")
    if all(is_global(address) for address in addresses):
        return addresses[0].partition("%")[0]
    if loopback and all(is_loopback(address) for address in addresses):
        return addresses[0].partition("%")[0]
    bad = next(a for a in addresses if not is_global(a))
    logger.warning("guard: %r resolves to %s, which is not a public address", host, bad)
    raise RefusedError(f"{host} {NOT_PUBLIC}")


def left(until: float) -> float | None:
    """Seconds before until, None for no deadline. Raises TimeoutError once it passed."""
    if until == math.inf:
        return None
    seconds = until - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("the deadline passed")
    return seconds


def addresses_within(host: str, port: int, until: float = math.inf) -> Sequence[AddressInfo]:
    """getaddrinfo for TCP, waited on until the deadline.

    A literal address resolves at once. A name resolves in a thread of its
    own, left to finish alone once the deadline passes. Raises TimeoutError
    then, and OSError or UnicodeError as getaddrinfo does.
    """
    try:
        ipaddress.ip_address(host.partition("%")[0])
    except ValueError:
        pass
    else:
        return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if until == math.inf:
        return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    found: list[Sequence[AddressInfo]] = []
    failed: list[BaseException] = []

    def look_up() -> None:
        try:
            found.append(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except BaseException as error:
            failed.append(error)

    worker = threading.Thread(target=look_up, name=f"resolve {host}", daemon=True)
    worker.start()
    worker.join(left(until))
    if worker.is_alive():
        raise TimeoutError(f"{host} did not resolve in time")
    if failed:
        raise failed[0]
    return found[0]


def resolve(host: str, port: int, until: float = math.inf) -> list[str]:
    """Every address host resolves to, in the resolver's order.

    Raises RefusedError, or OutOfTimeError when until passes first.
    """
    try:
        found = addresses_within(host, port, until)
    except TimeoutError:
        raise OutOfTimeError(f"{host} did not resolve in time") from None
    except (OSError, UnicodeError) as error:
        logger.warning("guard: %r does not resolve: %s", host, error)
        raise RefusedError(f"{host} {NOT_PUBLIC}") from None
    return list(dict.fromkeys(str(info[4][0]) for info in found))


def public(host: str, port: int = 443, loopback: bool = False, until: float = math.inf) -> str:
    """The one checked address of host, to connect to. Raises RefusedError or OutOfTimeError."""
    return checked(host, resolve(host, port, until), loopback)


def parse(url: object, schemes: tuple[str, ...], loopback: bool = False) -> Target:
    """The parts of a URL that may pass the guard, before resolving. Pure; raises RefusedError.

    loopback admits the plain scheme beside each secure one; check_scheme()
    later admits it only when the host is loopback.
    """
    if not isinstance(url, str) or not url.isascii() or not url.isprintable():
        raise RefusedError("a URL is printable ASCII")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise RefusedError(f"{url} is not a URL: {error}") from None
    plain = {LOOPBACK_SCHEMES[s] for s in schemes if s in LOOPBACK_SCHEMES} if loopback else set()
    if parts.scheme not in schemes and parts.scheme not in plain:
        raise RefusedError(f"{url} is not a {'/'.join(schemes)} URL")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise RefusedError(f"{parts.scheme}://{parts.hostname} carries credentials")
    if not parts.hostname:
        raise RefusedError(f"{url} names no host")
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if port is None:
        port = PORTS[parts.scheme]
    if port in BAD_PORTS:
        raise RefusedError(f"{parts.scheme}://{parts.hostname} names port {port}, which is refused")
    return Target(
        url=url,
        scheme=parts.scheme,
        host=parts.hostname,
        port=port,
        path=path,
    )


def check_scheme(target: Target, address: str) -> None:
    """Refuse a plain scheme on a host that is not loopback. Pure."""
    if target.scheme in LOOPBACK_SCHEMES.values() and not is_loopback(address):
        raise RefusedError(f"{target.url} is not encrypted and its host is not loopback")


def guard(
    url: str, schemes: tuple[str, ...], loopback: bool = False, until: float = math.inf
) -> Target:
    """A URL that passed every check, with its checked address. Raises
    RefusedError or OutOfTimeError."""
    target = parse(url, schemes, loopback)
    found = resolve(target.host, target.port, until)
    address = checked(target.host, found, loopback)
    check_scheme(target, address)
    return replace(target, address=address, addresses=tuple(found))


def relay(url: str, loopback: bool = False) -> Target:
    """A relay URL from an event, checked: wss, or ws on loopback when admitted."""
    return guard(url, RELAY_SCHEMES, loopback)


class Bounded(socket.socket):
    """Socket reads, writes and handshakes that wait at most until the deadline.

    Each call sets the socket timeout to the time left first, so many small
    reads share one deadline instead of each getting a full timeout. A
    connection arms the socket before each whole write too (DeadlineWrites).
    """

    until: float = math.inf

    def arm(self) -> None:
        self.settimeout(left(self.until))

    def recv(self, *args: Any) -> bytes:
        self.arm()
        return super().recv(*args)

    def recv_into(self, *args: Any) -> int:
        self.arm()
        return super().recv_into(*args)

    def send(self, *args: Any) -> int:
        self.arm()
        return super().send(*args)


class DeadlineSocket(Bounded, socket.socket):
    """A TCP socket bound by one deadline."""


class DeadlineSSLSocket(Bounded, ssl.SSLSocket):
    """A TLS socket bound by one deadline, its handshake included."""

    def do_handshake(self, *args: Any) -> None:
        self.arm()
        super().do_handshake(*args)


def connect_within(host: str, port: int, until: float) -> DeadlineSocket:
    """A TCP connection to host, resolved and connected before until.

    Raises TimeoutError past the deadline and OSError when no address connects.
    """
    error: OSError | None = None
    for family, kind, proto, _, address in addresses_within(host, port, until):
        sock = DeadlineSocket(family, kind, proto)
        sock.until = until
        try:
            sock.arm()
            sock.connect(address)
            return sock
        except TimeoutError:
            sock.close()
            raise
        except OSError as failed:
            sock.close()
            error = failed
    raise error or OSError(f"{host} resolves to no address")


def secure(
    context: ssl.SSLContext, sock: socket.socket, host: str, until: float
) -> DeadlineSSLSocket:
    """TLS over sock, checked against host, the handshake done before until."""
    context.sslsocket_class = DeadlineSSLSocket
    # A DeadlineSSLSocket, as sslsocket_class says; typeshed reads SSLSocket.
    tls = cast(
        DeadlineSSLSocket,
        context.wrap_socket(sock, server_hostname=host, do_handshake_on_connect=False),
    )
    tls.until = until
    try:
        tls.do_handshake()
    except BaseException:
        tls.close()
        raise
    return tls


class DeadlineWrites(http.client.HTTPConnection):
    """An http.client connection that arms its socket before each write.

    A whole write is one call on a plain socket, which waits up to the
    timeout as it stands, so the timeout is set to the time left first.
    """

    def send(self, data: Any) -> None:
        if self.sock is None and self.auto_open:
            self.connect()
        if isinstance(self.sock, Bounded):
            self.sock.arm()
        super().send(data)


class Connection(DeadlineWrites, http.client.HTTPConnection):
    """http.client to one checked address, naming the host in the Host header."""

    def __init__(self, target: Target, until: float) -> None:
        super().__init__(target.host, target.port)
        self.address = target.address
        self.until = until

    def connect(self) -> None:
        self.sock = connect_within(self.address, self.port, self.until)


class SecureConnection(DeadlineWrites, http.client.HTTPSConnection):
    """TLS to one checked address, with the certificate checked against the host name."""

    def __init__(self, target: Target, until: float) -> None:
        self.context = ssl.create_default_context()
        super().__init__(target.host, target.port, context=self.context)
        self.address = target.address
        self.until = until

    def connect(self) -> None:
        sock = connect_within(self.address, self.port, self.until)
        try:
            self.sock = secure(self.context, sock, self.host, self.until)
        except BaseException:
            sock.close()
            raise


def read_limited(
    response: http.client.HTTPResponse, limit: int, sink: Callable[[bytes], None] | None = None
) -> bytes:
    """The body, at most limit bytes. Raises TooLargeError, or TimeoutError past the deadline.

    With sink, each chunk goes to sink as it comes and the body returned is
    empty, so a large body is never held whole."""
    # Headers decode as latin-1, where a superscript two passes isdigit() and
    # int() refuses it, so a length counts only as at most 18 ASCII digits.
    text = (response.getheader("Content-Length") or "").strip()
    length = int(text) if text.isascii() and text.isdigit() and len(text) <= 18 else None
    if length is not None and length > limit:
        raise TooLargeError(f"the body is {length} bytes, over the limit of {limit}")
    chunks = []
    size = 0
    while True:
        chunk = response.read1(min(65536, limit + 1 - size))
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise TooLargeError(f"the body is over the limit of {limit} bytes")
        if sink is None:
            chunks.append(chunk)
        else:
            sink(chunk)
    if length is not None and size < length:
        raise FetchError(f"the body ended after {size} of {length} bytes")
    return b"".join(chunks)


def fetch(
    url: str,
    limit: int = LIMIT,
    deadline: float = DEADLINE,
    loopback: bool = False,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    *,
    agent: str,
    sink: Callable[[bytes], None] | None = None,
    data: bytes | None = None,
) -> Response:
    """One request to a URL, after the guard: GET or HEAD, or PUT with data or
    DELETE. Raises RefusedError or FetchError.

    agent is the User-Agent sent, the calling client's own name.

    The answer comes back whatever its status, a redirect included, which is
    never followed. The body holds at most limit bytes, and the whole
    exchange, name resolution and connect included, ends within deadline
    seconds of wall time, however slowly the server sends its bytes.
    A HEAD answer has an empty body, whatever its Content-Length says.
    With sink, the body goes to sink chunk by chunk, and the answer's body is
    empty (read_limited).
    """
    if method not in METHODS:
        raise RefusedError(f"outbound sends {' or '.join(METHODS)} only, not {method}")
    until = time.monotonic() + deadline
    target = guard(url, HTTP_SCHEMES, loopback, until)
    kind = SecureConnection if target.scheme == "https" else Connection
    connection = kind(target, until)
    sent = {"User-Agent": agent, "Accept-Encoding": "identity", **(headers or {})}
    try:
        connection.request(method, target.path, body=data, headers=sent)
        response = connection.getresponse()
        body = b"" if method == "HEAD" else read_limited(response, limit, sink)
        return Response(
            status=response.status,
            headers={name.lower(): value for name, value in response.getheaders()},
            body=body,
            url=url,
        )
    except TimeoutError:
        raise OutOfTimeError(f"{target.host} did not answer within {deadline:g} s") from None
    except (OSError, http.client.HTTPException) as error:
        # ssl.SSLError is an OSError: TLS, connect and protocol errors read alike.
        # The host alone: a URL's path or query may carry a token.
        logger.warning("fetch from %s failed: %s", target.host, type(error).__name__)
        raise FetchError(f"{target.host} {NO_ANSWER}") from None
    finally:
        connection.close()
