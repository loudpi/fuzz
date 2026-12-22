"""A relay's name is looked up once: nostr-sdk connects to the address the
host guard checked. Each relay here has a .invalid name that only Python's
resolver knows, so a second lookup by nostr-sdk would find nothing."""

import asyncio
import socket
import time
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest import mock

from loudpi.fuzz.adapters import kept, outbound
from loudpi.fuzz.adapters._pinned import NOT_ALLOWED, Pins
from loudpi.fuzz.adapters.relays import NostrRelays
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.values import Key as PublicKey
from loudpi.fuzz.ports import Filter
from loudpi.fuzz.signers import BunkerSigner

from .processes import Key, relay

NAME = "relay.invalid"
RESOLVE = socket.getaddrinfo


def resolve(host: Any, *args: Any, **kwargs: Any) -> Any:
    return RESOLVE("127.0.0.1" if host == NAME else host, *args, **kwargs)


@contextmanager
def named() -> Iterator[str]:
    """A nak relay, its URL by NAME, which resolves in Python alone."""
    with relay() as url, mock.patch("socket.getaddrinfo", resolve):
        yield url.replace("127.0.0.1", NAME)


class OneLookup(unittest.TestCase):
    def test_a_send_and_a_read_connect_to_the_checked_address(self) -> None:
        key = Key()
        event = key.sign(1, content="hello")
        relays = NostrRelays(loopback=True)
        with named() as url:
            sent = relays.send(event, [url], timeout=10.0)
            self.assertEqual([(o.server, o.status) for o in sent], [(url, "accepted")])
            wanted = Filter(kinds=(1,), authors=(PublicKey(str(event["pubkey"])),))
            found = relays.query([wanted], [url], outbox=(), timeout=10.0)
        self.assertEqual([e["id"] for e in found.events], [event["id"]])

    def test_the_kept_mode_connects_to_the_checked_address(self) -> None:
        author = PublicKey(str(Key().sign(1)["pubkey"]))
        loop = kept.Loop(MemoryStore(), "regtest", loopback=True)
        with named() as url:
            loop.start()
            try:
                loop.follow(url, [Filter(kinds=(1,), authors=(author,))])
                until = time.monotonic() + 10
                while not all(s.caught_up for s in loop.status()) and time.monotonic() < until:
                    time.sleep(0.05)
                self.assertEqual([(s.caught_up, s.error) for s in loop.status()], [(True, None)])
            finally:
                loop.stop()

    def test_a_bunker_signer_connects_to_the_checked_address(self) -> None:
        key = Key()
        with named() as url, key.bunker(url.replace(NAME, "127.0.0.1")) as uri:
            signer = BunkerSigner(uri.replace("127.0.0.1", NAME), timeout=10.0, loopback=True)
            unsigned = {"pubkey": signer.key, "created_at": 1, "kind": 1, "tags": [], "content": ""}
            self.assertEqual(signer.sign(unsigned)["pubkey"], signer.key)

    def test_the_proxy_connects_to_no_name_the_guard_did_not_pass(self) -> None:
        async def asked(host: bytes, port: int) -> bytes:
            pins = Pins()
            pins.pin(outbound.guard("ws://127.0.0.1:1234", outbound.RELAY_SCHEMES, True))
            async with pins:
                assert pins.server is not None
                at = pins.server.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection("127.0.0.1", at)
                writer.write(b"\x05\x01\x00\x05\x01\x00\x03" + bytes([len(host)]) + host)
                writer.write(port.to_bytes(2))
                await reader.readexactly(2)
                answer = await reader.readexactly(len(NOT_ALLOWED))
                writer.close()
                return answer

        self.assertEqual(asyncio.run(asked(b"localhost", 1234)), NOT_ALLOWED)
        self.assertEqual(asyncio.run(asked(b"127.0.0.1", 1235)), NOT_ALLOWED)
