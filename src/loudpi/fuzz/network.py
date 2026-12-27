"""What a program names when it makes a fuzz.Client: the first block of each
Bitcoin network, by which a chain server's network is told, and the forms a
relay URL and an Esplora URL take. Pure: no I/O.

GENESIS holds the hash of each network's first block, as Bitcoin Core names
the chain; every signet, a custom one too, shares signet's. relay_url()
gives the normal form of a ws or wss relay URL with no credentials, and
esplora_url() checks an http or https Esplora URL with no credentials, which
urllib would send to the resolver as part of the host name; no message
repeats a URL, so none shows a secret it held.
"""

from collections.abc import Mapping
from typing import Final
from urllib.parse import urlsplit, urlunsplit

from .model.values import BitcoinNetwork, BlockHash, RefusedError

# The hash of each network's first block, as /block-height/0 of an Esplora
# server gives it. Every signet, a custom one too, shares signet's.
GENESIS: Final[Mapping[BitcoinNetwork, BlockHash]] = {
    "main": BlockHash("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
    "testnet4": BlockHash("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"),
    "signet": BlockHash("00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"),
    "regtest": BlockHash("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"),
}

# The chains whose first block another chain has too, each with a later block
# that is its own, as (height, hash, what a server without it serves): the
# first block after Bitcoin Cash left mainnet, and the default signet's block
# 1, since every custom signet starts as it does.
OWN_BLOCKS: Final[Mapping[BitcoinNetwork, tuple[int, BlockHash, str]]] = {
    "main": (
        478559,
        BlockHash("00000000000000000019f112ec0a9982926f1258cdcc558dd7c3b7e5dc7fa148"),
        "a chain that left mainnet",
    ),
    "signet": (
        1,
        BlockHash("00000086d6b2636cb2a392d45edc4ec544a10024d30141c9adf4bfd9de533b53"),
        "a custom signet",
    ),
}


def other_chain(chain: BitcoinNetwork) -> str:
    """Why a chain server whose best chain lacks OWN_BLOCKS' block is refused,
    as far as that can be known: the server may only be behind it."""
    height, _, other = OWN_BLOCKS[chain]
    return (
        f"the chain server does not hold block {height} of {chain}: it serves {other},"
        " or is not synced that far"
    )


# Why an Esplora URL is refused, unless it is refused for its credentials.
NOT_HTTP: Final = "the Esplora URL is not an http or https URL"


# A relay URL longer than this is not one a client may use.
MAX_URL: Final[int] = 512


def relay_url(url: object) -> str | None:
    """The normal form of a relay URL, or None when it is not one a client may use."""
    if not isinstance(url, str) or len(url) > MAX_URL or not url.isascii():
        return None
    url = url.strip()
    if not url.isprintable() or " " in url:
        return None
    try:
        parts = urlsplit(url)
        if parts.port == 0:
            return None
    except ValueError:
        return None
    if parts.scheme.lower() not in ("ws", "wss") or not parts.hostname:
        return None
    if "@" in parts.netloc:
        return None
    netloc = parts.netloc.lower()
    path = "" if parts.path == "/" else parts.path
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def esplora_url(text: str) -> str:
    """The base URL of an Esplora server, as given, or RefusedError: http or
    https, with a host, and a port of digits when it names one. A URL with
    credentials is refused, and no message repeats the URL, so none shows a
    secret it held."""
    if type(text) is not str:
        raise RefusedError(NOT_HTTP)
    try:
        parts = urlsplit(text)
        # Read here, so a port that is not digits is refused.
        port = parts.port
    except ValueError:
        raise RefusedError(NOT_HTTP) from None
    if parts.scheme not in ("http", "https") or not parts.hostname or port == 0:
        raise RefusedError(NOT_HTTP)
    if "@" in parts.netloc:
        raise RefusedError("the Esplora URL holds credentials, which a client does not send")
    return text
