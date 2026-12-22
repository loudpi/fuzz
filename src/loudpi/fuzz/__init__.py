"""loudpi-fuzz: a Fuzz client's core, in Python, as `from loudpi import fuzz`.

fuzz.Client talks to the relays and the chain server, fuzz.Kept keeps
what it reads of the keys a program follows, fuzz.Esplora is the chain
server of v1, fuzz.drafts drafts what a key is asked to sign and a
payment, fuzz.timestamps reads NIP-03 proofs, fuzz.nip19 reads and writes
the npub, note, nprofile, nevent and naddr a Fuzz client shows, and every
error derives from fuzz.FuzzError. Each name loads when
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
    from . import timestamps as timestamps
    from ._fuzz import ADDRESS_KIND as ADDRESS_KIND
    from ._fuzz import KINDS as KINDS
    from ._fuzz import PATRON_PROOF_KIND as PATRON_PROOF_KIND
    from ._fuzz import PUBLICATION_KIND as PUBLICATION_KIND
    from ._fuzz import VECTORS as VECTORS
    from ._fuzz import encode as encode
    from ._fuzz import patron as patron
    from ._fuzz import payload as payload
    from .adapters._outbox import INBOX as INBOX
    from .adapters._outbox import RELAY_LIST as RELAY_LIST
    from .adapters._outbox import inbox_relays as inbox_relays
    from .adapters._outbox import inboxes as inboxes
    from .adapters._outbox import outboxes as outboxes
    from .adapters._outbox import read_relays as read_relays
    from .adapters._outbox import write_relays as write_relays
    from .adapters.blossom import BlossomServers as BlossomServers
    from .adapters.esplora import Esplora as Esplora
    from .adapters.relays import NostrRelays as NostrRelays
    from .client import Client as Client
    from .client import Missed as Missed
    from .client import NoFileError as NoFileError
    from .client import Published as Published
    from .client import Reading as Reading
    from .client import Uploaded as Uploaded
    from .file import FileStore as FileStore
    from .keep import Caps as Caps
    from .kept import Kept as Kept
    from .kept import Lag as Lag
    from .kept import RelayLag as RelayLag
    from .kept_chain import ChainLag as ChainLag
    from .memory import MemoryStore as MemoryStore
    from .model.values import BitcoinAddress as BitcoinAddress
    from .model.values import Coordinate as Coordinate
    from .model.values import FileHash as FileHash
    from .model.values import FuzzError as FuzzError
    from .model.values import Key as Key
    from .model.values import OutOfTimeError as OutOfTimeError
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
    from .ports import ChainKept as ChainKept
    from .ports import ChainSource as ChainSource
    from .ports import ChainStore as ChainStore
    from .ports import Filter as Filter
    from .ports import KeptBlock as KeptBlock
    from .ports import Outcome as Outcome
    from .ports import Relays as Relays
    from .ports import Signer as Signer
    from .ports import Store as Store
    from .ports import Wallet as Wallet
    from .signers import BunkerSigner as BunkerSigner
    from .signers import NsecSigner as NsecSigner
    from .wallets import WifWallet as WifWallet

# The version of the Fuzz text the library speaks. The library's own version,
# in pyproject.toml, counts apart from it.
FUZZ_VERSION: Final[str] = "3.0.0"

# The public modules read as names of the package.
MODULES: Final[tuple[str, ...]] = ("drafts", "nip19", "timestamps")

# Each public name, by the module that holds it. They load when first read
# (PEP 562), so a program, or the test vectors' interpreter, that imports one part
# of the library loads only that part. The names from _fuzz and
# adapters._outbox are those modules' own objects.
PUBLIC: Final[dict[str, str]] = {
    "Client": ".client",
    "Esplora": ".adapters.esplora",
    "Filter": ".ports",
    "FuzzError": ".model.values",
    "Missed": ".client",
    "NostrRelays": ".adapters.relays",
    "Outcome": ".ports",
    "Published": ".client",
    "Reading": ".client",
    "RefusedError": ".model.values",
    "WrongTipError": ".model.values",
    "NsecSigner": ".signers",
    "BunkerSigner": ".signers",
    "WifWallet": ".wallets",
    "BlossomServers": ".adapters.blossom",
    "NoFileError": ".client",
    "OutOfTimeError": ".model.values",
    "Uploaded": ".client",
    # The kept mode, its lag report, the stores it keeps events in under
    # their caps, and where kept.chain keeps what it read.
    "Kept": ".kept",
    "Lag": ".kept",
    "RelayLag": ".kept",
    "ChainLag": ".kept_chain",
    "Store": ".ports",
    "ChainStore": ".ports",
    "ChainKept": ".ports",
    "KeptBlock": ".ports",
    "MemoryStore": ".memory",
    "FileStore": ".file",
    "Caps": ".keep",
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
    # The Fuzz kinds and the Fuzz output.
    "ADDRESS_KIND": "._fuzz",
    "PUBLICATION_KIND": "._fuzz",
    "PATRON_PROOF_KIND": "._fuzz",
    "KINDS": "._fuzz",
    "VECTORS": "._fuzz",
    "encode": "._fuzz",
    "patron": "._fuzz",
    "payload": "._fuzz",
    # The reads of NIP-65 and NIP-17 relay lists.
    "RELAY_LIST": ".adapters._outbox",
    "INBOX": ".adapters._outbox",
    "outboxes": ".adapters._outbox",
    "inboxes": ".adapters._outbox",
    "write_relays": ".adapters._outbox",
    "read_relays": ".adapters._outbox",
    "inbox_relays": ".adapters._outbox",
}

__all__ = ["FUZZ_VERSION", *MODULES, *PUBLIC]


def __getattr__(name: str) -> object:
    if name in MODULES:
        return import_module(f".{name}", __name__)
    if name in PUBLIC:
        return getattr(import_module(PUBLIC[name], __name__), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
