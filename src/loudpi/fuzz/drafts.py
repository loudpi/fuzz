"""The drafts: the events a Fuzz client asks a Nostr public key to sign.

A Draft is the kind, tags and content of one event, before any key signs it.
Draft.unsigned(key, created_at) gives the whole NIP-01 unsigned event, the
shape a NIP-07 or a NIP-46 signer takes; this is the no-key path, and
signing through a Signer sits on top of it. Reached as fuzz.drafts.<name>,
so fuzz.drafts.publication never sits beside fuzz.Publication.

- address_record(): the bitcoin and bip322 tags, and the i and k tags Fuzz Publishing, The Event
  says it SHOULD hold, its Bitcoin address in lower case when bech32. The
  BIP-322 signature names a key the request does not, so it is checked only
  once signed.
- publication(): one d tag, the file's hash, and no content (Fuzz Publishing, Publication).
- withdrawal(): a deletion request (NIP-09) with one a and one e tag per
  publication and one k tag of the publication kind.
- patron_proof(): one d tag, the txid, and no content (Fuzz Patronage, Patron Proof).
- plan() and psbt(): a payment in a patron's name, Fuzz's own selector, and
  its PSBT (loudpi.fuzz.psbt).

No draft holds an expiration tag (Fuzz Publishing, The Event; Fuzz Patronage,
Patron Proof) or an alt tag, which loudpi adds.
"""

from dataclasses import dataclass

from . import _fuzz as fuzz
from .model.events import DELETION_REQUEST, Publication
from .model.values import (
    BitcoinNetwork,
    FileHash,
    Key,
    RefusedError,
    Seconds,
    Txid,
    address_text,
    bitcoin_address,
)
from .psbt import Coin as Coin
from .psbt import InsufficientFundsError as InsufficientFundsError
from .psbt import Spender as Spender
from .psbt import TransactionPlan as TransactionPlan
from .psbt import plan as plan
from .psbt import psbt as psbt

# Fuzz Publishing, The Event: the i tag names the Bitcoin address as NIP-73 writes one, and the
# k tag names that form.
EXTERNAL_ADDRESS = "bitcoin:address:"
EXTERNAL_KIND = "bitcoin:address"


@dataclass(frozen=True, slots=True)
class Draft:
    """An event a Fuzz client asks a Nostr public key to sign: its kind, tags
    and content, before it is signed."""

    kind: int
    tags: tuple[tuple[str, ...], ...]
    content: str

    def unsigned(self, key: Key, created_at: Seconds) -> dict[str, object]:
        """The NIP-01 unsigned event key would sign at created_at, as a new
        object each call, in the shape NIP-07's signEvent takes."""
        return {
            "pubkey": key,
            "created_at": created_at,
            "kind": self.kind,
            "tags": [list(tag) for tag in self.tags],
            "content": self.content,
        }


def address_record(address: str, signature: str, chain: BitcoinNetwork) -> Draft:
    """The address record asking a key to say its Bitcoin address is address,
    with the signature the address's wallet made over "Fuzz: " and the key;
    RefusedError for a string that names no Bitcoin address on chain (Rule
    10). A bech32 string is written in lower case."""
    text = address_text(bitcoin_address(address, chain), chain)
    tags = (
        ("bitcoin", text),
        ("bip322", signature),
        ("i", EXTERNAL_ADDRESS + text),
        ("k", EXTERNAL_KIND),
    )
    return Draft(fuzz.ADDRESS_KIND, tags, "")


def publication(file: FileHash) -> Draft:
    """The publication of a file, by its hash (Fuzz Publishing, Publication)."""
    return Draft(fuzz.PUBLICATION_KIND, (("d", file),), "")


def withdrawal(*publications: Publication) -> Draft:
    """The deletion request withdrawing publications, all of one key, or
    RefusedError for none or for publications of two keys."""
    if not publications:
        raise RefusedError("a withdrawal names at least one publication")
    if len({found.key for found in publications}) != 1:
        raise RefusedError("a withdrawal names the publications of one key")
    tags: list[tuple[str, ...]] = []
    for found in publications:
        tags += [("a", found.coordinate), ("e", found.id)]
    tags.append(("k", str(fuzz.PUBLICATION_KIND)))
    return Draft(DELETION_REQUEST, tuple(tags), "")


def patron_proof(txid: Txid) -> Draft:
    """The patron proof claiming the transaction txid (Fuzz Patronage, Patron Proof)."""
    return Draft(fuzz.PATRON_PROOF_KIND, (("d", txid),), "")
