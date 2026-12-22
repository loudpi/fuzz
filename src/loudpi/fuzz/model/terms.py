"""The derived terms of Fuzz, one pure function each, in the Fuzz text's words.

Each function takes the View of one Fuzz client first, then what it asks
about, and returns its answer; nothing is stored, so a reorg or a newly seen
event changes the answer the next time it is asked. The names are the
words of the Fuzz text's glossary. A term that reads which transactions are
confirmed raises WrongTipError when the View knows no best chain (Definitions And Test Vectors,
Best chain and confirmed); every other term still answers.
"""

from collections.abc import Iterable, Mapping
from typing import NamedTuple

from .. import _fuzz as fuzz
from .chain import Transaction
from .events import NostrSet, Publication
from .values import BitcoinAddress, Coordinate, Key, Sats, Seconds, Txid, WrongTipError, parts_of
from .view import View


def latest[E: (Publication, NostrSet)](versions: Iterable[E]) -> E | None:
    """The latest version: the largest created_at, ties to the lowest
    event id (NIP-01); None when there is no version."""
    return min(versions, key=lambda version: (-version.created_at, version.id), default=None)


def deleted(view: View, at: Coordinate, since: Seconds) -> bool:
    """A deletion request by the coordinate's own key names it at or after
    since. A deletion request by event id never counts."""
    _, signer, _ = parts_of(at)
    return any(
        request.key == signer and request.created_at >= since and at in request.coordinates
        for request in view.withdrawals
    )


def versions_at(view: View, at: Coordinate) -> list[Publication]:
    """Every version of the publication at a coordinate the view holds."""
    return [publication for publication in view.publications if publication.coordinate == at]


def bitcoin_addresses_named(view: View, key: Key) -> frozenset[BitcoinAddress]:
    """Each Bitcoin address of key's address records."""
    return frozenset(r.bitcoin_address for r in view.address_records if r.key == key)


def bitcoin_address_of(view: View, key: Key) -> BitcoinAddress | None:
    """The one Bitcoin address key's address records name, when no other
    key's address record names it; otherwise none."""
    named = bitcoin_addresses_named(view, key)
    if len(named) != 1:
        return None
    (bitcoin_address,) = named
    shared = any(
        r.bitcoin_address == bitcoin_address and r.key != key for r in view.address_records
    )
    return None if shared else bitcoin_address


def is_publisher(view: View, key: Key) -> bool:
    """Whether key has a Bitcoin address and has signed at least one publication,
    withdrawn ones included."""
    return bitcoin_address_of(view, key) is not None and any(
        publication.key == key for publication in view.publications
    )


def is_withdrawn(view: View, publication: Coordinate) -> bool:
    """Whether its own key signed a withdrawal naming its coordinate at or after
    the created_at of its latest version. A coordinate of no publication the
    view holds is not withdrawn."""
    newest = latest(versions_at(view, publication))
    return newest is not None and deleted(view, publication, newest.created_at)


def is_publication(view: View, at: Coordinate) -> bool:
    """The view holds a version of a publication at this coordinate,
    withdrawn or not."""
    return bool(versions_at(view, at))


def set_version(view: View, at: Coordinate) -> NostrSet | None:
    """The latest version of the set at a coordinate, or None when the view
    holds none or the set's own key deleted it at or after that version."""
    newest = latest(found for found in view.sets if found.coordinate == at)
    if newest is None or deleted(view, at, newest.created_at):
        return None
    return newest


def _deletions(view: View) -> dict[Coordinate, Seconds]:
    """The created_at of the newest deletion request naming each coordinate
    by the coordinate's own key: deleted() read for every coordinate at once."""
    found: dict[Coordinate, Seconds] = {}
    for request in view.withdrawals:
        for at in request.coordinates:
            if parts_of(at)[1] == request.key and request.created_at >= found.get(at, Seconds(0)):
                found[at] = request.created_at
    return found


def publication_lists(view: View) -> frozenset[Coordinate]:
    """Every set that is a publication list, the least set closed
    under the rule "one of its items points at a publication or at a set
    already a publication list", so a ring of sets that reaches no
    publication is never one."""
    versions: dict[Coordinate, list[NostrSet]] = {}
    for version in view.sets:
        versions.setdefault(version.coordinate, []).append(version)
    deletions = _deletions(view)
    # The sets, not deleted, that hold each item.
    holding: dict[Coordinate, list[Coordinate]] = {}
    for at, each in versions.items():
        newest = latest(each)
        if newest is None or (at in deletions and deletions[at] >= newest.created_at):
            continue
        for item in newest.items:
            holding.setdefault(item, []).append(at)
    found: set[Coordinate] = set()
    reached = list({publication.coordinate for publication in view.publications})
    while reached:
        for at in holding.get(reached.pop(), ()):
            if at not in found:
                found.add(at)
                reached.append(at)
    return frozenset(found)


def is_publication_list(view: View, at: Coordinate) -> bool:
    """The set at this coordinate is a publication list."""
    return at in publication_lists(view)


def items(view: View, at: Coordinate) -> tuple[Coordinate, ...]:
    """A publication list's items, its public `a` items in order
    that point at a publication or a publication list; empty for anything
    that is not a publication list."""
    lists = publication_lists(view)
    version = set_version(view, at) if at in lists else None
    if version is None:
        return ()
    published = {publication.coordinate for publication in view.publications}
    return tuple(i for i in version.items if i in published or i in lists)


# Patronage, read from the best chain.


def confirmed(view: View) -> frozenset[Txid]:
    """The txids on the view's best chain, or WrongTipError when it knows none."""
    if view.confirmed is None:
        raise WrongTipError("the chain up to the tip cannot be read")
    return view.confirmed


def fuzz_keys(transaction: Transaction) -> list[Key]:
    """The key each Fuzz output of the transaction names, in output
    order. An output with the Fuzz layout and 32 bytes that are not a valid
    BIP-340 key is not a Fuzz output (decoder rule 2)."""
    found = []
    for output in transaction.outputs:
        named = fuzz.layout_key(output.script)
        if named is not None and fuzz.is_x_only_key(named):
            found.append(Key(named.hex()))
    return found


def named_key(transaction: Transaction) -> Key | None:
    """The key of the transaction's one Fuzz output; none when it has
    no Fuzz output or more than one."""
    found = fuzz_keys(transaction)
    return found[0] if len(found) == 1 else None


def net(view: View, transaction: Transaction, publisher: Key) -> Sats:
    """What the transaction pays the publisher's Bitcoin address, less
    what it spends from that Bitcoin address, never below zero; zero when
    the key has no Bitcoin address."""
    bitcoin_address = bitcoin_address_of(view, publisher)
    return Sats(0) if bitcoin_address is None else _net(transaction, bitcoin_address)


def _net(transaction: Transaction, address: BitcoinAddress) -> Sats:
    """What the transaction pays address, less what it spends from it, never below zero."""
    paid = sum(output.sats for output in transaction.outputs if output.script == address)
    spent = sum(output.sats for output in transaction.spends if output.script == address)
    return Sats(max(0, paid - spent))


def _paid_at(view: View) -> dict[BitcoinAddress, Key]:
    """The publisher each Bitcoin address pays: bitcoin_address_of() and
    is_publisher() read for every key at once. No two publishers have one
    Bitcoin address, since an address two keys name is neither's."""
    named: dict[Key, set[BitcoinAddress]] = {}
    naming: dict[BitcoinAddress, set[Key]] = {}
    for record in view.address_records:
        named.setdefault(record.key, set()).add(record.bitcoin_address)
        naming.setdefault(record.bitcoin_address, set()).add(record.key)
    published = {publication.key for publication in view.publications}
    return {
        address: key
        for address, keys in naming.items()
        for key in keys
        if len(keys) == 1 and len(named[key]) == 1 and key in published
    }


def publishers(view: View) -> frozenset[Key]:
    """Every key the view holds that is a publisher."""
    return frozenset(_paid_at(view).values())


def is_patronage(view: View, patron: Key, transaction: Transaction, publisher: Key) -> bool:
    """Whether the transaction is confirmed, names the patron in its one Fuzz
    output, and pays the publisher a net above zero."""
    return (
        transaction.txid in confirmed(view)
        and named_key(transaction) == patron
        and is_publisher(view, publisher)
        and net(view, transaction, publisher) > 0
    )


class _Patronage(NamedTuple):
    """One patronage the view holds, private: a derived term is a
    function, never a class of the model."""

    patron: Key
    txid: Txid
    publisher: Key
    sats: Sats


def _patronages(view: View) -> list[_Patronage]:
    """Each patronage the view holds, with its net; WrongTipError when the view
    knows no best chain."""
    on_chain = confirmed(view)
    paid_at = _paid_at(view)
    found = []
    for transaction in view.transactions:
        patron = named_key(transaction)
        if patron is None or transaction.txid not in on_chain:
            continue
        paid = {BitcoinAddress(output.script) for output in transaction.outputs}
        for publisher, address in sorted((paid_at[a], a) for a in paid if a in paid_at):
            sats = _net(transaction, address)
            if sats > 0:
                found.append(_Patronage(patron, transaction.txid, publisher, sats))
    return found


def is_patron(view: View, key: Key) -> bool:
    """Whether some patronage names the key."""
    return any(found.patron == key for found in _patronages(view))


def proof_counts(view: View, key: Key, txid: Txid) -> bool:
    """Whether key signed a patron proof of the transaction, and the transaction
    holds at least one patronage naming key; it then covers every one."""
    found = _patronages(view)
    claimed = any(proof.key == key and proof.txid == txid for proof in view.patron_proofs)
    return claimed and any(p.patron == key and p.txid == txid for p in found)


def sats_between(view: View, *, patron: Key, publisher: Key) -> Sats:
    """The sum of the nets of every patronage naming the patron and
    paying the publisher. Not symmetric: patron and publisher are named."""
    found = _patronages(view)
    return Sats(sum(p.sats for p in found if p.patron == patron and p.publisher == publisher))


def _table(view: View) -> dict[tuple[Key, Key], Sats]:
    """sats_between for every (patron, publisher) pair above zero: the one
    table patrons_of and publishers_of read two ways."""
    found: dict[tuple[Key, Key], Sats] = {}
    for p in _patronages(view):
        found[p.patron, p.publisher] = Sats(found.get((p.patron, p.publisher), 0) + p.sats)
    return found


def patrons_of(view: View, publisher: Key) -> Mapping[Key, Sats]:
    """Each patron of the publisher, with the sats of their patronages."""
    return {k: s for (k, p), s in _table(view).items() if p == publisher}


def publishers_of(view: View, patron: Key) -> Mapping[Key, Sats]:
    """Each publisher the patron is named for, with the sats."""
    return {p: s for (k, p), s in _table(view).items() if k == patron}
