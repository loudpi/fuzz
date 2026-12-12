"""The patron proof: the Nostr key signs "this transaction is mine".

The Fuzz text's glossary: a patron proof is "an event in which a Nostr key
signs 'this transaction is mine'; it counts when that transaction holds at
least one patronage naming that key, and then covers every patronage in
it". loudpi.fuzz.model reads it (events.PatronProof, terms.proof_counts); this
module writes it and holds the check of its shape a client runs before it
publishes one.

Its shape is the one of the Fuzz text's test vectors
(https://cassius66.com/posts/fuzz/test-vectors.md): the kind fuzz.PATRON_PROOF_KIND
and a d tag with the txid, 64 lowercase hex. The writer adds a NIP-31 alt
tag for clients that do not know the kind, and nothing else:

    {"kind": PATRON_PROOF, "content": "",
     "tags": [["d", "<txid>"], ["alt", "Fuzz patron proof"]]}

It holds no amount and names no publisher: the chain says what the
transaction pays, and one proof covers every patronage in it. The kind is
addressable, one version per key and txid, and no deletion undoes it, since
a proof counts once the key has signed one. The check refuses a `status`
tag: a patron proof says only "this transaction is mine", never "declined".
"""

import re
from collections.abc import Mapping

from .. import _fuzz as fuzz
from ..model.values import RefusedError
from . import register

PATRON_PROOF = fuzz.PATRON_PROOF_KIND
D = "d"  # NIP-01, the txid
ALT = "alt"  # NIP-31
ALT_TEXT = "Fuzz patron proof"
# A tag the check refuses: a patron proof holds no status.
STATUS = "status"
# Tags the writer adds: the d and the alt. A relay limit holds the rest.
MAX_TAGS = 8
TXID = re.compile(r"[0-9a-f]{64}")


def check(event: dict[str, object]) -> str | None:
    """Why a patron proof is refused, or None: exactly one d, the
    txid in 64 lowercase hex, no status tag, empty content."""
    tags = event.get("tags")
    if not isinstance(tags, list):
        return "a patron proof holds tags"
    named = [tag for tag in tags if isinstance(tag, list) and tag[:1] == [D]]
    if len(named) != 1:
        return "a patron proof holds exactly one d tag"
    if len(named[0]) < 2 or not TXID.fullmatch(str(named[0][1])):
        return "a patron proof's d is the txid, 64 lowercase hex characters"
    if any(isinstance(tag, list) and tag[:1] == [STATUS] for tag in tags):
        return 'a patron proof says only "this transaction is mine", so it holds no status tag'
    if len(tags) > MAX_TAGS:
        return f"a patron proof holds at most {MAX_TAGS} tags"
    if event.get("content") != "":
        return "a patron proof has empty content"
    return None


def template(txid: str, created_at: int = 0) -> dict[str, object]:
    """An unsigned patron proof of one transaction. Raises ValueError."""
    found: dict[str, object] = {
        "kind": PATRON_PROOF,
        "created_at": created_at,
        "tags": [[D, txid], [ALT, ALT_TEXT]],
        "content": "",
    }
    problem = check(found)
    if problem is not None:
        raise RefusedError(problem)
    return found


def txid(event: Mapping[str, object]) -> str | None:
    """The txid of a patron proof the check passed; None for any other kind."""
    if event.get("kind") != PATRON_PROOF:
        return None
    tags = event.get("tags")
    for tag in tags if isinstance(tags, list) else []:
        if isinstance(tag, list) and len(tag) >= 2 and tag[0] == D:
            return str(tag[1])
    return None


register(PATRON_PROOF, "patron proof", check)
