"""Real local processes for the itests: a nak relay on 127.0.0.1, and events
nak signs with a throwaway key made for the run.

The key: a throwaway secret key this module makes · in the test process and
the environment of each nak it starts, never on argv, where ps shows it ·
read by the test run alone, gone at exit.
"""

import json
import os
import secrets
import socket
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager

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
def relay(*, blossom: bool = False) -> Iterator[str]:
    """A nak relay on 127.0.0.1, its URL, stopped on exit; with blossom, a
    Blossom server too, on the same port over http."""
    port = free_port()
    extra = ["--blossom"] if blossom else []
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
