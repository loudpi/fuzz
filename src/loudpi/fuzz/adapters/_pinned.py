"""The addresses nostr-sdk connects to: the ones the host guard checked.

nostr-sdk takes a relay's URL and would look its name up again, so a DNS
answer could switch addresses between the check and the connect. Each
nostr-sdk client here connects through a SOCKS5 proxy on 127.0.0.1 that
Pins runs in the client's own loop. nostr-sdk asks it for a name and a
port, and it connects to the addresses the guard checked for them, and to
nothing for a name it was not given. TLS runs end to end, checked against
the name.

It also counts what each relay sends, as bytes off the wire and so before
anything is parsed, and cuts a relay that goes past its budget.
"""

import asyncio
import ipaddress
import time
from collections.abc import Callable
from contextlib import suppress
from functools import partial
from typing import Self, cast

from nostr_sdk import Proxy, RelayLimits

from . import outbound

# SOCKS5 (RFC 1928): version 5, no authentication, a CONNECT's answer with no
# bound address, and the sizes of the two address types that are not a name.
NO_AUTHENTICATION = b"\x05\x00"
CONNECTED = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
NOT_ALLOWED = b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"
NOT_REACHED = b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00"
NAME = 3
SIZES = {1: 4, 4: 16}
# The bytes one relay may send in one call, TLS and framing included. The
# events loudpi's publishers had on three public relays in December 2026 came
# to 15 kB in all, the largest 2 kB, so this leaves room for a relay that
# holds a hundred times as much.
RELAY_BYTES = 2 * 1024 * 1024
# The bytes all the relays of one call may send: four relays at their budget.
# Parsed events take far more than their size on the wire: a read of relays
# that each send their whole budget grew a process by up to 125 MB.
QUERY_BYTES = 4 * RELAY_BYTES
# A parsed tag takes about 400 bytes of memory, thirty times what it takes on
# the wire, so tags are counted apart: those past LIGHT_TAGS in one event, by
# relay and by query. Our events hold at most 13 tags, so none of them counts.
LIGHT_TAGS = 32
RELAY_TAGS = 10_000
QUERY_TAGS = 4 * RELAY_TAGS
# What a relay may send even once QUERY_BYTES are spent, so a few large relays
# cannot crowd out the others: far over what one relay of ours sends.
RELAY_FLOOR = 256 * 1024


def limits() -> RelayLimits:
    """nostr-sdk's own limits, off but for the largest message, which is a
    relay's budget: nostr-sdk skips what breaks one without a word, so an
    event's size is checked by its reader, which names the relay."""
    # nostr-sdk's generated binding leaves the constructor unannotated.
    made = cast(Callable[[], RelayLimits], RelayLimits)()
    return made.disable().message_max_size(RELAY_BYTES)


def named(host: str) -> str:
    """host as Pins holds it: an address in its short form, a name in lower case."""
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host.lower()


class Pins:
    """The hosts the guard passed, served as a proxy while entered. Each
    host and port may send per_relay bytes and all of them total, each at
    least floor: from each entry on, or in each window seconds, when given."""

    def __init__(
        self,
        per_relay: int = RELAY_BYTES,
        total: int = QUERY_BYTES,
        floor: int = RELAY_FLOOR,
        window: float | None = None,
    ) -> None:
        self.addresses: dict[tuple[str, int], tuple[str, ...]] = {}
        self.server: asyncio.Server | None = None
        self.per_relay, self.total, self.floor, self.window = per_relay, total, floor, window
        self.urls: dict[str, tuple[str, int]] = {}
        # Why the TCP connection to a host and port failed.
        self.failed: dict[tuple[str, int], str] = {}
        self.open: dict[tuple[str, int], set[asyncio.StreamWriter]] = {}
        self.clear()

    def clear(self) -> None:
        self.spent: dict[tuple[str, int], int] = {}
        self.sum = 0
        self.tags: dict[str, int] = {}
        self.tag_sum = 0
        # Why each host and port was cut, and whether by what it sent itself.
        self.cut: dict[tuple[str, int], tuple[str, bool]] = {}
        self.since = time.monotonic()
        self.ended: dict[tuple[str, int], asyncio.Event] = {}

    def holds(self, url: str, tags: int) -> bool:
        """Count the tags of one event kept from the relay at url; False, and
        it is not to be kept, past a budget."""
        count = max(0, tags - LIGHT_TAGS)
        spent = self.tags.get(url, 0) + count
        if count and (spent > RELAY_TAGS or self.tag_sum + count > QUERY_TAGS):
            return False
        self.tags[url] = spent
        self.tag_sum += count
        return True

    async def cut_off(self, url: str) -> None:
        """Return once the relay at url is cut."""
        key = self.urls[url]
        event = self.ended.setdefault(key, asyncio.Event())
        if key not in self.cut:
            await event.wait()

    def pin(self, target: outbound.Target) -> None:
        key = named(target.host), target.port
        self.addresses[key] = target.addresses
        self.urls[target.url] = key

    def unreached(self, url: str) -> str | None:
        """Why the TCP connection to the relay at url failed, if it did."""
        key = self.urls.get(url)
        return None if key is None else self.failed.get(key)

    def why(self, url: str) -> tuple[str, bool] | None:
        """Why the relay at url was cut, and whether for what it sent itself
        rather than for what the call's relays sent together."""
        self.renew()
        key = self.urls.get(url)
        return None if key is None else self.cut.get(key)

    def drop(self, url: str, reason: str) -> None:
        """Cut the relay at url for what it sent."""
        key = self.urls.get(url)
        if key is not None:
            self.close(key, reason, True)

    def close(self, key: tuple[str, int], reason: str, own: bool) -> None:
        self.cut.setdefault(key, (reason, own))
        if key in self.ended:
            self.ended[key].set()
        for writer in self.open.pop(key, ()):
            writer.close()

    def renew(self) -> None:
        if self.window is not None and time.monotonic() - self.since > self.window:
            self.clear()

    def charge(self, key: tuple[str, int], size: int) -> bool:
        """Count size bytes from key; False, and key is cut, past a budget."""
        self.renew()
        spent = self.spent[key] = self.spent.get(key, 0) + size
        self.sum += size
        if spent > self.per_relay:
            self.close(key, f"sent more than {self.per_relay} bytes", True)
        elif self.sum > self.total and spent > self.floor:
            self.close(key, f"the relays sent more than {self.total} bytes together", False)
        return key not in self.cut

    async def __aenter__(self) -> Self:
        self.clear()
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self.server is not None:
            self.server.close()
            self.server.close_clients()

    def proxy(self) -> Proxy:
        assert self.server is not None, "Pins serves only while entered"
        return Proxy.all(f"127.0.0.1:{self.server.sockets[0].getsockname()[1]}")

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            with suppress(OSError, asyncio.IncompleteReadError):
                await self.connect(reader, writer)
        finally:
            writer.close()

    async def connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        _, methods = await reader.readexactly(2)
        await reader.readexactly(methods)
        writer.write(NO_AUTHENTICATION)
        kind = (await reader.readexactly(4))[3]
        if kind == NAME:
            size = (await reader.readexactly(1))[0]
            host = (await reader.readexactly(size)).decode("ascii", "replace")
        else:
            host = str(ipaddress.ip_address(await reader.readexactly(SIZES.get(kind, 4))))
        port = int.from_bytes(await reader.readexactly(2))
        addresses = self.addresses.get((named(host), port))
        key = named(host), port
        self.renew()
        if addresses is None or key in self.cut:
            writer.write(NOT_ALLOWED)
            return
        for address in addresses:
            try:
                far, to = await asyncio.open_connection(address, port)
            except ConnectionRefusedError:
                self.failed[key] = "refused"
                continue
            except OSError as error:
                self.failed[key] = error.strerror or "no connection"
                continue
            self.failed.pop(key, None)
            writer.write(CONNECTED)
            lines = self.open.setdefault(key, set())
            lines.add(writer)
            try:
                await asyncio.gather(pipe(reader, to), pipe(far, writer, partial(self.charge, key)))
            finally:
                lines.discard(writer)
                to.close()
            return
        writer.write(NOT_REACHED)


async def pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    charge: Callable[[int], bool] | None = None,
) -> None:
    """What reader gives, to writer, until either side ends or charge says no."""
    with suppress(OSError):
        while data := await reader.read(65536):
            if charge is not None and not charge(len(data)):
                break
            writer.write(data)
            await writer.drain()
    writer.close()
