"""Real local processes for the itests: a nak relay on 127.0.0.1, and events
nak signs with a throwaway key made for the run.

The key: a throwaway secret key this module makes · in the test process and
the environment of each nak it starts, never on argv, where ps shows it ·
read by the test run alone, gone at exit.
"""

import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress

from loudpi.fuzz.events.nip01 import JsonObject


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


def wait_for(port: int, seconds: float = 10.0) -> None:
    """Return once 127.0.0.1:port takes a connection, or fail."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listens on 127.0.0.1:{port}")


@contextmanager
def relay(*, blossom: bool = False, auth: bool = False) -> Iterator[str]:
    """A nak relay on 127.0.0.1, its URL, stopped on exit; with blossom, a
    Blossom server too, on the same port over http; with auth, one that
    refuses every read and write without NIP-42 authentication."""
    port = free_port()
    extra = ["--blossom"] if blossom else []
    extra += ["--auth"] if auth else []
    process = subprocess.Popen(
        ["nak", "serve", "--hostname", "127.0.0.1", "--port", str(port), *extra],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for(port)
        yield f"ws://127.0.0.1:{port}"
    finally:
        process.terminate()
        process.wait(timeout=10)


# The GUID RFC 6455 adds to a websocket key for its accept value.
WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@contextmanager
def silent() -> Iterator[str]:
    """A relay on 127.0.0.1 that takes the websocket handshake and then never
    answers, its URL: a read of it is always late. Closed on exit."""
    server = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []

    def hold(conn: socket.socket) -> None:
        with suppress(OSError):  # a socket shut on exit ends the hold
            asked = b""
            while b"\r\n\r\n" not in asked:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                asked += chunk
            lines = asked.decode().split("\r\n")
            key = next(
                line.split(":", 1)[1].strip()
                for line in lines
                if line.lower().startswith("sec-websocket-key:")
            )
            accept = base64.b64encode(
                hashlib.sha1((key + WEBSOCKET_GUID).encode()).digest()
            ).decode()
            conn.sendall(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            while conn.recv(4096):
                pass

    def serve() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            held.append(conn)
            threading.Thread(target=hold, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield f"ws://127.0.0.1:{server.getsockname()[1]}"
    finally:
        # A shutdown wakes the threads blocked in accept and recv.
        for open_socket in (server, *held):
            with suppress(OSError):
                open_socket.shutdown(socket.SHUT_RDWR)
            open_socket.close()


class Key:
    """A throwaway Nostr key nak signs with."""

    def __init__(self) -> None:
        self._secret = secrets.token_hex(32)

    def __repr__(self) -> str:
        return "Key(<throwaway>)"

    @property
    def secret(self) -> str:
        """The secret in hex, for an NsecSigner in a test: the test's own."""
        return self._secret

    @contextmanager
    def bunker(self, relay_url: str) -> Iterator[str]:
        """A nak bunker for this key on relay_url, and its bunker URI, stopped
        on exit. nak writes the key to stderr to say how to restart it; the
        lines are read here for the URI alone and never shown."""
        env = {**os.environ, "NOSTR_SECRET_KEY": self._secret}
        process = subprocess.Popen(
            ["nak", "bunker", relay_url],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert process.stderr is not None
            uri = ""
            for line in process.stderr:
                if line.strip().startswith("bunker: "):
                    uri = line.strip().removeprefix("bunker: ")
                    break
            if not uri:
                raise RuntimeError("nak bunker gave no bunker URI")
            yield uri
        finally:
            process.terminate()
            process.wait(timeout=10)

    def sign(self, kind: int, tags: list[list[str]] | None = None, content: str = "") -> JsonObject:
        """An event of kind this key signs, through nak."""
        args = ["nak", "event", "-k", str(kind), "-c", content]
        for tag in tags or []:
            args += ["-t", f"{tag[0]}={';'.join(tag[1:])}"]
        env = {**os.environ, "NOSTR_SECRET_KEY": self._secret}
        done = subprocess.run(
            args, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20
        )
        found: JsonObject = json.loads(done.stdout.strip().splitlines()[-1])
        return found
