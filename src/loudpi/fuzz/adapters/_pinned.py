"""The addresses nostr-sdk connects to: the ones the host guard checked.

nostr-sdk takes a relay's URL and would look its name up again, so a DNS
answer could switch addresses between the check and the connect. Each
nostr-sdk client here connects through a SOCKS5 proxy on 127.0.0.1 that
Pins runs in the client's own loop. nostr-sdk asks it for a name and a
port, and it connects to the addresses the guard checked for them, and to
nothing for a name it was not given. TLS runs end to end, checked against
the name.
"""

import asyncio
import ipaddress
from contextlib import suppress
from typing import Self

from nostr_sdk import Proxy

from . import outbound

# SOCKS5 (RFC 1928): version 5, no authentication, a CONNECT's answer with no
# bound address, and the sizes of the two address types that are not a name.
NO_AUTHENTICATION = b"\x05\x00"
CONNECTED = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
NOT_ALLOWED = b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"
NOT_REACHED = b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00"
NAME = 3
SIZES = {1: 4, 4: 16}


def named(host: str) -> str:
    """host as Pins holds it: an address in its short form, a name in lower case."""
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host.lower()


class Pins:
    """The hosts the guard passed, served as a proxy while entered."""

    def __init__(self) -> None:
        self.addresses: dict[tuple[str, int], tuple[str, ...]] = {}
        self.server: asyncio.Server | None = None

    def pin(self, target: outbound.Target) -> None:
        self.addresses[named(target.host), target.port] = target.addresses

    async def __aenter__(self) -> Self:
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
        if addresses is None:
            writer.write(NOT_ALLOWED)
            return
        for address in addresses:
            try:
                far, to = await asyncio.open_connection(address, port)
            except OSError:
                continue
            writer.write(CONNECTED)
            try:
                await asyncio.gather(pipe(reader, to), pipe(far, writer))
            finally:
                to.close()
            return
        writer.write(NOT_REACHED)


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """What reader gives, to writer, until either side ends."""
    with suppress(OSError):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    writer.close()
