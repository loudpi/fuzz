"""loudpi-fuzz: a Fuzz client's core, in Python, as `from loudpi import fuzz`.

fuzz.Client talks to the relays and the chain server, fuzz.Esplora is the
chain server of v1, fuzz.drafts drafts what a key is asked to sign and a
payment, fuzz.nip19 reads and writes the npub, note, nprofile, nevent and
naddr a Fuzz client shows, and every error derives from fuzz.FuzzError. Each name loads when
first read, and opens no connection; the pure core imports none of
loudpi.fuzz.adapters. loudpi-fuzz imports nothing from
the programs that use it, so it installs and runs alone.
"""

import logging
from importlib import import_module
from typing import TYPE_CHECKING, Final

# A library logs, and the program decides where it goes: with no handler
# of its own, a warning would reach stderr through logging's last resort.
logging.getLogger(__name__).addHandler(logging.NullHandler())

if TYPE_CHECKING:
    from . import drafts as drafts
    from . import nip19 as nip19
    from .adapters.blossom import BlossomServers as BlossomServers
    from .adapters.esplora import Esplora as Esplora
    from .adapters.relays import NostrRelays as NostrRelays
    from .client import Client as Client
    from .client import Missed as Missed
    from .client import NoFileError as NoFileError
    from .client import Reading as Reading
    from .client import Uploaded as Uploaded
    from .model.values import BitcoinAddress as BitcoinAddress
    from .model.values import Coordinate as Coordinate
    from .model.values import FileHash as FileHash
    from .model.values import FuzzError as FuzzError
    from .model.values import Key as Key
    from .model.values import RefusedError as RefusedError
    from .model.values import Sats as Sats
    from .model.values import Txid as Txid
    from .model.values import WrongTipError as WrongTipError
    from .model.values import address_text as address_text
    from .model.values import bitcoin_address as bitcoin_address
    from .model.values import bitcoin_network as bitcoin_network
    from .model.values import coordinate as coordinate
    from .model.values import file_hash as file_hash
    from .model.values import key as key
    from .model.values import txid as txid
    from .ports import BlobStore as BlobStore
    from .ports import ChainSource as ChainSource
    from .ports import Filter as Filter
    from .ports import Outcome as Outcome
    from .ports import Relays as Relays
    from .ports import Signer as Signer
    from .ports import Wallet as Wallet
    from .signers import BunkerSigner as BunkerSigner
    from .signers import NsecSigner as NsecSigner
    from .wallets import WifWallet as WifWallet

# The version of the Fuzz text the library speaks. The library's own version,
# in pyproject.toml, counts apart from it.
FUZZ_VERSION: Final[str] = "3.0.0"

# Each public name, by the module that holds it. They load when first read
# (PEP 562), so a program, or the test vectors' interpreter, that imports one part
# of the library loads only that part.
PUBLIC: Final[dict[str, str]] = {
    "Client": ".client",
    "Esplora": ".adapters.esplora",
    "Filter": ".ports",
    "FuzzError": ".model.values",
    "Missed": ".client",
    "NostrRelays": ".adapters.relays",
    "Outcome": ".ports",
    "Reading": ".client",
    "RefusedError": ".model.values",
    "WrongTipError": ".model.values",
    "NsecSigner": ".signers",
    "BunkerSigner": ".signers",
    "WifWallet": ".wallets",
    "BlossomServers": ".adapters.blossom",
    "NoFileError": ".client",
    "Uploaded": ".client",
    "BlobStore": ".ports",
    "ChainSource": ".ports",
    "Relays": ".ports",
    "Signer": ".ports",
    "Wallet": ".ports",
    "BitcoinAddress": ".model.values",
    "Coordinate": ".model.values",
    "FileHash": ".model.values",
    "Key": ".model.values",
    "Sats": ".model.values",
    "Txid": ".model.values",
    "address_text": ".model.values",
    "bitcoin_address": ".model.values",
    "bitcoin_network": ".model.values",
    "coordinate": ".model.values",
    "file_hash": ".model.values",
    "key": ".model.values",
    "txid": ".model.values",
}

# The public modules, which load when first read too.
MODULES: Final[tuple[str, ...]] = ("drafts", "nip19")

__all__ = ["FUZZ_VERSION", *MODULES, *PUBLIC]


def __getattr__(name: str) -> object:
    if name in MODULES:
        return import_module(f".{name}", __name__)
    if name in PUBLIC:
        return getattr(import_module(PUBLIC[name], __name__), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
