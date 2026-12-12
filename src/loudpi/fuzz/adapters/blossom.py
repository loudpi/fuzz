"""The Blossom adapter: Blossom servers over HTTP, a ports.BlobStore.

BlossomServers uploads a file to each server named (BUD-02, PUT /upload),
downloads a file by its hash from the first server that gives its bytes
(GET /<sha256>), and deletes it from each server named (DELETE /<sha256>).
An upload and a delete carry an authorization, a kind 24242 event the
caller's Signer signs (BUD-01), which expires in AUTHORIZATION_SECONDS. A
download checks the bytes against the hash (Definitions And Test Vectors,
File), and bytes that are not the file are refused, never returned. Every
server passes the host guard, loopback ones only when the adapter is made with
loopback=True, and every request sends the caller's User-Agent.
"""

import base64
import hashlib
import json
import time
from collections.abc import Sequence

from ..model.values import FileHash, FuzzError, RefusedError, Seconds, is_the_file
from ..ports import Outcome, Signer
from . import USER_AGENT, outbound

AUTHORIZATION = 24242
AUTHORIZATION_SECONDS = 300
# The largest file read back, in bytes.
LARGEST = 100_000_000


def authorization(signer: Signer, verb: str, file: FileHash) -> str:
    """The Authorization header of a request: a kind 24242 event, signed by
    signer, for verb on file, in base64 (BUD-01)."""
    now = int(time.time())
    unsigned = {
        "pubkey": signer.key,
        "created_at": Seconds(now),
        "kind": AUTHORIZATION,
        "tags": [["t", verb], ["x", file], ["expiration", str(now + AUTHORIZATION_SECONDS)]],
        "content": f"{verb.capitalize()} {file}",
    }
    signed = signer.sign(unsigned)
    return "Nostr " + base64.b64encode(json.dumps(signed).encode()).decode()


def outcome_of(server: str, response: outbound.Response, file: FileHash) -> Outcome:
    """The Outcome of an upload or delete answer: accepted on a 2xx, its
    upload's descriptor naming the file; refused with the server's reason."""
    reason = response.headers.get("x-reason", "")
    if response.status == 401:
        return Outcome(server, "auth", reason or "authorization refused")
    if not 200 <= response.status < 300:
        return Outcome(server, "refused", reason or f"HTTP {response.status}")
    return Outcome(server, "accepted", "")


class BlossomServers:
    """Blossom servers over HTTP: the Blossom adapter of fuzz.Client."""

    def __init__(self, *, loopback: bool = False, user_agent: str = USER_AGENT) -> None:
        self.loopback = loopback
        self.user_agent = user_agent

    def request(
        self, url: str, method: str, timeout: float, headers: dict[str, str], data: bytes | None
    ) -> outbound.Response:
        return outbound.fetch(
            url,
            LARGEST,
            timeout,
            self.loopback,
            headers,
            method,
            agent=self.user_agent,
            data=data,
        )

    def upload(
        self, data: bytes, servers: Sequence[str], signer: Signer, *, timeout: float
    ) -> tuple[Outcome, ...]:
        file = FileHash(hashlib.sha256(data).hexdigest())
        until = time.monotonic() + timeout
        header = authorization(signer, "upload", file)
        found = []
        for server in servers:
            headers = {
                "Authorization": header,
                "Content-Type": "application/octet-stream",
                "X-SHA-256": file,
            }
            url = server.rstrip("/") + "/upload"
            found.append(self.sent(server, url, "PUT", left(until), headers, data, file))
        return tuple(found)

    def delete(
        self, file: FileHash, servers: Sequence[str], signer: Signer, *, timeout: float
    ) -> tuple[Outcome, ...]:
        until = time.monotonic() + timeout
        header = authorization(signer, "delete", file)
        return tuple(
            self.sent(
                server,
                f"{server.rstrip('/')}/{file}",
                "DELETE",
                left(until),
                {"Authorization": header},
                None,
                file,
            )
            for server in servers
        )

    def sent(
        self,
        server: str,
        url: str,
        method: str,
        timeout: float,
        headers: dict[str, str],
        data: bytes | None,
        file: FileHash,
    ) -> Outcome:
        try:
            response = self.request(url, method, timeout, headers, data)
        except outbound.OutOfTimeError:
            return Outcome(server, "timeout", "no answer in time")
        except RefusedError, FuzzError:
            return Outcome(server, "failed", "refused by the host guard or not reached")
        return outcome_of(server, response, file)

    def download(self, file: FileHash, servers: Sequence[str], *, timeout: float) -> bytes | None:
        until = time.monotonic() + timeout
        for server in servers:
            try:
                url = f"{server.rstrip('/')}/{file}"
                response = self.request(url, "GET", left(until), {}, None)
            except FuzzError:
                continue
            if response.status == 200 and is_the_file(response.body, file):
                return response.body
        return None


def left(until: float) -> float:
    return max(0.0, until - time.monotonic())
