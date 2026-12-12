"""What Blossom itself defines, for any client: a blob is named by its hash.

A blob's name is the SHA-256 of its bytes in 64 lowercase hex characters,
and a server serves it at <server>/<sha256>, with any file extension after
it (BUD-01). A key lists the servers that hold its blobs in a kind 10063
event of server tags (BUD-03). candidate() builds a blob's URL on one server,
extension() takes an extension from a URL, origin() the origin a URL names,
and server_lists() reads each key's latest list.

No URL is judged here. Which servers and schemes a client fetches from,
or lets a browser fetch from, is the client's own rule.
"""

import re
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

SERVER_LIST = 10063  # BUD-03, the user's server list
SERVER = "server"  # BUD-03, one server of the list

HASH = re.compile(r"[0-9a-f]{64}")
EXT = re.compile(r"[A-Za-z0-9]{1,10}")


def origin(url: str) -> str:
    """scheme://host[:port] of a URL, without credentials or path."""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"


def extension(url: str | None) -> str:
    """The extension of the last path segment of url, with its dot, or ''."""
    if not url:
        return ""
    try:
        segment = urlsplit(url).path.rsplit("/", 1)[-1]
    except ValueError:
        return ""
    _, dot, ext = segment.rpartition(".")
    return dot + ext if dot and EXT.fullmatch(ext) else ""


def candidate(server: str, sha256: str, ext: str) -> str | None:
    """The blob URL on one server, or None when the server is not a plain base URL."""
    if "?" in server or "#" in server:
        return None
    return f"{server.rstrip('/')}/{sha256}{ext}"


def server_lists(events: Iterable[Mapping[str, object]]) -> dict[str, tuple[str, ...]]:
    """Each key to the servers its latest kind 10063 names, in order and once
    each (BUD-03). The latest is the largest created_at, a tie going to the
    lowest id (NIP-01). No URL is judged here: which servers a client fetches
    from is its own rule."""
    latest: dict[str, tuple[int, str, tuple[str, ...]]] = {}
    for event in events:
        key, at, id_, tags = (event.get(name) for name in ("pubkey", "created_at", "id", "tags"))
        if event.get("kind") != SERVER_LIST or not isinstance(key, str):
            continue
        if type(at) is not int or not isinstance(id_, str) or not isinstance(tags, list):
            continue
        held = latest.get(key)
        if held is not None and (-held[0], held[1]) <= (-at, id_):
            continue
        named = (
            tag[1] for tag in tags if isinstance(tag, list) and len(tag) > 1 and tag[0] == SERVER
        )
        latest[key] = (at, id_, tuple(dict.fromkeys(str(server) for server in named)))
    return {key: servers for key, (_, _, servers) in latest.items()}
