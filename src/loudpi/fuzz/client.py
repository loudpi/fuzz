"""fuzz.Client: the object through which a Fuzz client talks to the relays
and the chain server. It holds what a program decides
once, its Bitcoin network, its servers and its relays, and checks it when
made; it keeps no key, no loop and no connection between calls.

- chain is the Bitcoin network read, by Bitcoin Core's name. Mainnet is read
  only with live=True, and live=True is for mainnet alone, so a test setup
  never reaches mainnet by a mistyped setting. live and loopback are True or
  False, never a setting read as text, since "false", "0" and "no" are all
  true.
- chain_server is a ChainSource, fuzz.Esplora(url) in v1. Its
  genesis is checked against GENESIS[chain] before the client's first chain
  call, and a server of another chain is refused (the server is
  trusted for the rest).
- read_relays and write_relays are lists of ws or wss URLs with no
  credentials, each named once. relays is the relay adapter, NostrRelays by
  default, whose host guard admits loopback relays only with loopback=True,
  on any chain.
- user_agent names the program in the requests the client's HTTP adapters
  make, loudpi-fuzz and its version by default.

Every method is sync; one that reaches nostr-sdk runs a loop of its own for
the call. timeout is the seconds the whole call may take.
"""

import base64
import hashlib
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import zip_longest
from typing import cast

from . import _fuzz as fuzz
from . import wire
from .adapters import USER_AGENT
from .adapters._pinned import LIGHT_TAGS
from .adapters.blossom import BlossomServers
from .adapters.esplora import Esplora
from .adapters.relays import NostrRelays
from .drafts import Draft
from .events.nip01 import problem
from .keep import names_asked
from .model import terms
from .model.curve import Curve
from .model.events import (
    DELETION_REQUEST,
    AddressRecord,
    NostrSet,
    SignedEvent,
    event,
    held,
    record_address,
)
from .model.values import (
    BitcoinAddress,
    BitcoinNetwork,
    BlockHash,
    Coordinate,
    FileHash,
    FuzzError,
    Key,
    RefusedError,
    Seconds,
    Txid,
    address_text,
    bitcoin_network,
    coordinate,
    is_the_file,
    key,
    parts_of,
    script_type,
)
from .model.view import View, view
from .network import GENESIS, OWN_BLOCKS, other_chain, relay_url
from .ports import BlobStore, ChainSource, ChainTx, Filter, Outcome, RelayAnswer, Relays, Signer

# The i tag value that names a Bitcoin address (Fuzz Publishing, One Bitcoin Address Per Key).
ADDRESS_TAG = "bitcoin:address:"
# The signature checks one read starts: a signature of one key takes one, of
# a 20 key multisig at most 20, so this covers hundreds of records. A record
# past it is not checked, and its Bitcoin address is missed; one already
# begun is checked in full.
QUESTION_CHECKS = 4000
# The older pages asked of a relay whose answer to a by-address query is full.
# One page holds CAP records, and an honest address has one record a key, so
# a few pages read past any honest answer. Past them the addresses are missed.
OLDER_PAGES = 4
# What one read holds of the events its queries give: the characters of their
# content and tags, and the tags past LIGHT_TAGS in each. Past either, an event
# is left out and the read relays are missed.
READ_BYTES = 16 * 1024 * 1024
READ_TAGS = 40_000


@dataclass(frozen=True, slots=True)
class Missed:
    """What a read did not get in time: the chain server's genesis, tip or a
    block's status; relays; the history of Bitcoin addresses, or the records
    naming them; transactions a
    patron proof names; set items not followed, and coordinates a store's
    cap dropped a version of; and keys a store's cap dropped events of."""

    chain_server: bool = False
    relays: tuple[str, ...] = ()
    addresses: tuple[BitcoinAddress, ...] = ()
    txids: tuple[Txid, ...] = ()
    coordinates: tuple[Coordinate, ...] = ()
    keys: tuple[Key, ...] = ()


@dataclass(frozen=True, slots=True)
class Reading:
    """What one read saw, as a View for the client's chain, and what it missed."""

    view: View
    missed: Missed


def relay_list(given: object, name: str) -> tuple[str, ...]:
    """The relays of a setting, each a ws or wss URL with no credentials, named
    once; RefusedError otherwise. A string is refused, so one URL given as text
    is never read letter by letter."""
    if isinstance(given, str) or not isinstance(given, Sequence):
        raise RefusedError(f"{name} is not a list of relay URLs")
    seen: dict[str, int] = {}
    for index, url in enumerate(given):
        found = relay_url(url)
        if found is None or url != url.strip():
            raise RefusedError(f"{name}[{index}] is not a ws or wss relay URL with no credentials")
        if found in seen:
            raise RefusedError(f"{name}[{index}] is {name}[{seen[found]}] again")
        seen[found] = index
    return tuple(given)


class Client:
    """A Fuzz client's link to the relays and the chain server."""

    def __init__(
        self,
        *,
        chain: str,
        chain_server: ChainSource,
        read_relays: Sequence[str] = (),
        write_relays: Sequence[str] = (),
        live: bool = False,
        loopback: bool = False,
        user_agent: str = USER_AGENT,
        relays: Relays | None = None,
        blossom_servers: Sequence[str] = (),
        blobs: BlobStore | None = None,
    ) -> None:
        self.chain: BitcoinNetwork = bitcoin_network(chain)
        # By type, not by truth: a setting read as text, "false" or "0", is true.
        for name, flag in (("live", live), ("loopback", loopback)):
            if type(flag) is not bool:
                raise RefusedError(f"{name} is not True or False")
        if self.chain == "main" and not live:
            raise RefusedError("mainnet is read only with live=True")
        if live and self.chain != "main":
            raise RefusedError(f"live=True is for mainnet alone, not {self.chain}")
        self.live = live
        self.loopback = loopback
        # An Esplora given no User-Agent sends the client's.
        if isinstance(chain_server, Esplora):
            chain_server = chain_server.named(user_agent)
        self.chain_server = chain_server
        # Whether check_genesis is done with OWN_BLOCKS: the server was found
        # to hold the block, or kept.chain, the server here, checks it itself.
        self.own_block_checked = False
        self.read_relays = relay_list(read_relays, "read_relays")
        self.write_relays = relay_list(write_relays, "write_relays")
        self.user_agent = user_agent
        self.relays: Relays = relays if relays is not None else NostrRelays(loopback=loopback)
        if isinstance(blossom_servers, str) or not isinstance(blossom_servers, Sequence):
            raise RefusedError("blossom_servers is not a list of server URLs")
        self.blossom_servers = tuple(blossom_servers)
        self.blobs: BlobStore = (
            blobs if blobs is not None else BlossomServers(loopback=loopback, user_agent=user_agent)
        )

    @property
    def blossom(self) -> Blossom:
        """The client's Blossom servers: upload, download and delete a file."""
        return Blossom(self)

    def check_genesis(self, timeout: float) -> None:
        """RefusedError unless the chain server's first block is GENESIS[chain]
        and, once per client, its best chain holds the block OWN_BLOCKS names
        for the chain; FuzzError when either cannot be read."""
        until = time.monotonic() + timeout
        found = self.chain_server.genesis(timeout)
        if found != GENESIS[self.chain]:
            raise RefusedError(f"the chain server serves another chain than {self.chain}")
        own = OWN_BLOCKS.get(self.chain)
        if own is None or self.own_block_checked:
            return
        if not self.chain_server.in_best_chain(own[1], left(until)):
            raise RefusedError(other_chain(self.chain))
        self.own_block_checked = True

    def read(
        self,
        *,
        publishers: Iterable[str] = (),
        patrons: Iterable[str] = (),
        sets: Iterable[str] = (),
        kept: Iterable[Mapping[str, object]] = (),
        timeout: float = 8.0,
    ) -> Reading:
        """What the relays and the chain server hold of the publishers, the
        patrons and the sets named, as a View for the client's chain, with
        kept, the copies the caller keeps, merged in. RefusedError when the
        chain server serves another chain."""
        named = {"publishers": publishers, "patrons": patrons, "sets": sets}
        for name, given in named.items():
            if isinstance(given, str):
                raise RefusedError(f"{name} is a list, not one string")
        return _Read(self, timeout).run(
            [key(text) for text in publishers],
            [key(text) for text in patrons],
            [coordinate(text) for text in sets],
            list(kept),
        )

    def send(
        self, signed: Mapping[str, object], *, named: Sequence[str] = (), timeout: float = 8.0
    ) -> tuple[Outcome, ...]:
        """Send a signed event to the write relays and to the relays named,
        never to a relay the event names; one Outcome per relay. RefusedError
        for an event whose id or signature does not hold, or of a kind Fuzz
        reads that Fuzz would not read (an address record whose signature
        names another key, a patron proof without one d tag)."""
        why = problem(dict(signed))
        if why is not None:
            raise RefusedError(f"the event does not hold: {why}")
        event(signed, self.chain)
        targets = list(dict.fromkeys([*self.write_relays, *relay_list(named, "named")]))
        return self.relays.send(signed, targets, timeout=timeout)

    def publish(
        self,
        draft: Draft,
        signer: Signer,
        *,
        created_at: int | None = None,
        named: Sequence[str] = (),
        timeout: float = 8.0,
    ) -> Published:
        """Sign a draft with signer, which the client does not keep, and send
        it as send() does: draft.unsigned(signer.key, created_at), now unless
        given, then signer.sign, then send. The answer holds the signed event,
        so its id can be kept and it can be sent again."""
        at = Seconds(int(time.time()) if created_at is None else created_at)
        signed = signer.sign(draft.unsigned(signer.key, at))
        return Published(signed, self.send(signed, named=named, timeout=timeout))

    def broadcast(self, signed: bytes, *, timeout: float = 8.0) -> Txid:
        """Send a transaction the caller's own Wallet signed, given as a
        finalized PSBT or as raw bytes, through the chain server; its txid.
        A PSBT is extracted through bdkpython's Psbt.extract_tx, which checks
        its fee rate. The chain server's genesis is checked
        first. Mainnet takes live=True, which the client already holds."""
        raw = extracted(signed)
        wire.read(raw)
        until = time.monotonic() + timeout
        self.check_genesis(left(until))
        return self.chain_server.broadcast(raw, left(until), live=self.live)


@dataclass(frozen=True, slots=True)
class Published:
    """A draft published: the event as signed, and what each relay made of it."""

    event: Mapping[str, object]
    outcomes: tuple[Outcome, ...]


@dataclass(frozen=True, slots=True)
class Uploaded:
    """A file uploaded: its hash, and what each Blossom server made of it."""

    file: FileHash
    outcomes: tuple[Outcome, ...]


class NoFileError(FuzzError):
    """No server asked gave the bytes of the file named."""


class Blossom:
    """client.blossom: the client's Blossom servers, through its BlobStore.
    A Signer signs each upload's and delete's authorization, and the client
    keeps none."""

    def __init__(self, client: Client) -> None:
        self.client = client

    def upload(self, data: bytes, signer: Signer, *, timeout: float = 30.0) -> Uploaded:
        """Upload data to each of the client's Blossom servers."""
        file = FileHash(hashlib.sha256(data).hexdigest())
        servers = self.client.blossom_servers
        outcomes = self.client.blobs.upload(data, servers, signer, timeout=timeout)
        return Uploaded(file, outcomes)

    def download(
        self, file: FileHash, *, servers: Sequence[str] = (), timeout: float = 30.0
    ) -> bytes:
        """The bytes of file from the servers named, or the client's own,
        checked against its hash: bytes that are not the file are never
        returned. NoFileError when no server gives them."""
        asked = servers or self.client.blossom_servers
        found = self.client.blobs.download(file, asked, timeout=timeout)
        if found is None or not is_the_file(found, file):
            raise NoFileError(f"no Blossom server asked gave the file {file}")
        return found

    def delete(
        self, file: FileHash, signer: Signer, *, timeout: float = 8.0
    ) -> tuple[Outcome, ...]:
        """Delete file from each of the client's Blossom servers."""
        servers = self.client.blossom_servers
        return self.client.blobs.delete(file, servers, signer, timeout=timeout)


PSBT_MAGIC = b"psbt\xff"


def extracted(signed: bytes) -> bytes:
    """The raw transaction of a finalized PSBT, or signed itself when it is
    raw; RefusedError for a PSBT that does not extract, or one with an input
    that holds neither a scriptSig nor a witness: it is not signed."""
    if not signed.startswith(PSBT_MAGIC):
        return signed
    import bdkpython

    try:
        transaction = bdkpython.Psbt(base64.b64encode(signed).decode()).extract_tx()
    except (bdkpython.PsbtParseError, bdkpython.ExtractTxError) as error:
        raise RefusedError(f"the PSBT does not extract: {type(error).__name__}") from None
    for spent in transaction.input():
        if not spent.witness and not bytes(spent.script_sig.to_bytes()):
            raise RefusedError("the PSBT has an input that is not signed and finalized")
    return bytes(transaction.serialize())


def left(until: float) -> float:
    return max(0.0, until - time.monotonic())


class _Read:
    """The steps of one Client.read, within its timeout."""

    def __init__(self, client: Client, timeout: float) -> None:
        self.client = client
        self.until = time.monotonic() + timeout
        self.raws: list[Mapping[str, object]] = []
        self.missed_relays: list[str] = []
        self.capped_keys: list[Key] = []
        self.capped: list[Coordinate] = []
        # The addresses whose by-address answer was not read to its end.
        self.cut_short: dict[BitcoinAddress, None] = {}
        self.asked: frozenset[str] = frozenset()
        # Each raw event read, by identity, once checked.
        self.checked: dict[int, SignedEvent | None] = {}
        # The address records past QUESTION_CHECKS, by identity.
        self.unchecked: dict[int, Mapping[str, object]] = {}
        self.curve = Curve()
        self.bytes = 0
        self.tags = 0

    def query(self, filters: Sequence[Filter], outbox: Sequence[Key] = ()) -> None:
        """Read filters from the read relays and the outbox's write relays."""
        if not filters or left(self.until) <= 0:
            return
        answer = self.ask(filters, self.client.read_relays, outbox)
        self.hold(answer.events)
        self.missed_relays += answer.missed
        # A capped relay may hold more than it gave, whether or not the
        # Relays filling the slot counts it missed.
        self.missed_relays += [report.relay for report in answer.reports if report.capped]

    def ask(
        self, filters: Sequence[Filter], relays: Sequence[str], outbox: Sequence[Key] = ()
    ) -> RelayAnswer:
        answer = self.client.relays.query(filters, relays, outbox=outbox, timeout=left(self.until))
        self.capped_keys += answer.keys
        self.capped += answer.coordinates
        return answer

    def older(self, filter: Filter, relay: str, page: list[Mapping[str, object]]) -> bool:
        """Read filter further back from a relay whose answer, page, was full:
        whether all of it was read within OLDER_PAGES and the time. A second
        that fills a page is stepped over, and what it held is not all read."""
        until: int | None = None
        stepped = False
        for _ in range(OLDER_PAGES):
            if not page or left(self.until) <= 0:
                return False
            oldest = min(cast(int, raw["created_at"]) for raw in page)
            if until is None or oldest < until:
                until = oldest
            else:
                until, stepped = until - 1, True
            answer = self.ask([replace(filter, until=until)], [relay])
            have = {raw["id"] for raw in self.raws}
            self.hold(raw for raw in answer.events if raw["id"] not in have)
            page = list(answer.events)
            if not any(report.capped for report in answer.reports):
                return not stepped and relay not in answer.missed
            if not all(report.eose for report in answer.reports):
                return False
        return False

    def hold(self, events: Iterable[Mapping[str, object]]) -> None:
        """Add the events read, within READ_BYTES and READ_TAGS."""
        for raw in events:
            tags = cast(list[list[str]], raw.get("tags") or [])
            size = len(str(raw.get("content", ""))) + sum(len(v) for t in tags for v in t)
            heavy = max(0, len(tags) - LIGHT_TAGS)
            if self.bytes + size > READ_BYTES or (heavy and self.tags + heavy > READ_TAGS):
                self.missed_relays += self.client.read_relays
                continue
            self.bytes += size
            self.tags += heavy
            self.raws.append(raw)

    def check(self, raw: Mapping[str, object]) -> SignedEvent | None:
        """held of an event read, checked once, or None for an address record
        past QUESTION_CHECKS."""
        if id(raw) in self.checked:
            return self.checked[id(raw)]
        if raw.get("kind") == fuzz.ADDRESS_KIND and self.curve.checks >= QUESTION_CHECKS:
            self.unchecked[id(raw)] = raw
            return None
        found = self.checked[id(raw)] = held(raw, self.client.chain, self.curve)
        return found

    def signed(self) -> list[SignedEvent]:
        """Each event read that holds, in order. The records of the keys asked
        are checked first, one of each key in turn."""
        own: dict[object, list[Mapping[str, object]]] = {}
        for raw in self.raws:
            if raw.get("kind") == fuzz.ADDRESS_KIND and raw.get("pubkey") in self.asked:
                own.setdefault(raw.get("pubkey"), []).append(raw)
        for turn in zip_longest(*own.values()):
            for raw in turn:
                if raw is not None:
                    self.check(raw)
        return [e for raw in self.raws if (e := self.check(raw)) is not None]

    def query_naming(self, addresses: set[BitcoinAddress]) -> None:
        """Read the records naming addresses (Fuzz Publishing, One Bitcoin
        Address Per Key), less those whose bitcoin tag names another."""
        chain, before = self.client.chain, len(self.raws)
        filters = records_naming(addresses, chain)
        if not filters or left(self.until) <= 0:
            return
        answer = self.ask(filters, self.client.read_relays)
        self.hold(answer.events)
        # A full relay is missed only if the older pages do not reach its end.
        full = {report.relay for report in answer.reports if report.capped and report.eose}
        self.missed_relays += [relay for relay in answer.missed if relay not in full]
        for report in answer.reports:
            if report.relay not in full:
                if report.capped:
                    self.cut_short.update(dict.fromkeys(addresses))
                    self.missed_relays.append(report.relay)
                continue
            ids = set(report.ids)
            page = [raw for raw in answer.events if raw["id"] in ids]
            if not self.older(filters[0], report.relay, page):
                self.cut_short.update(dict.fromkeys(addresses))
                self.missed_relays.append(report.relay)
        self.raws[before:] = [r for r in self.raws[before:] if names_asked(r, filters, chain)]

    def run(
        self,
        publishers: list[Key],
        patrons: list[Key],
        sets: list[Coordinate],
        kept: list[Mapping[str, object]],
    ) -> Reading:
        chain = self.client.chain
        self.asked = frozenset([*publishers, *patrons])
        # Step 2: the publishers' and patrons' events, and each set asked.
        self.query(step_two(publishers, patrons, sets), owners(publishers, patrons, sets))
        # Step 3: every record naming a publisher's Bitcoin address (Fuzz
        # Publishing, One Bitcoin Address Per Key), then each set's items, a
        # level at a time (Fuzz Publishing, Publication List).
        named = {
            r.bitcoin_address
            for r in self.signed()
            if isinstance(r, AddressRecord) and r.key in publishers
        }
        self.query_naming(named)
        unfollowed = self.follow_sets(sets)
        # Step 4: the chain.
        missed_chain = False
        transactions: dict[Txid, ChainTx] = {}
        missed_addresses: list[BitcoinAddress] = []
        missed_txids: list[Txid] = []
        tip: BlockHash | None = None
        try:
            self.client.check_genesis(left(self.until))
            tip = self.client.chain_server.tip(left(self.until))
        except RefusedError:
            raise
        except FuzzError, OSError:
            missed_chain = True
        seen = self.view(transactions.values(), None)
        if tip is not None:
            for key in publishers:
                address = terms.bitcoin_address_of(seen, key)
                if address is None:
                    continue
                try:
                    history = self.client.chain_server.history(address, tip, left(self.until))
                except FuzzError, OSError:
                    missed_addresses.append(address)
                    continue
                if not history.complete:
                    missed_addresses.append(address)
                for found in history.transactions:
                    transactions[found.transaction.txid] = found
            for proof in seen.patron_proofs:
                if proof.key not in patrons or proof.txid in transactions:
                    continue
                try:
                    found_tx = self.client.chain_server.transaction(proof.txid, left(self.until))
                except FuzzError, OSError:
                    missed_txids.append(proof.txid)
                    continue
                if found_tx is not None:
                    transactions[proof.txid] = found_tx
        # Step 5: the records naming each Bitcoin address a patron's
        # transactions pay, and those keys' publications and withdrawals.
        paid = {
            BitcoinAddress(output.script)
            for tx in transactions.values()
            for output in tx.transaction.outputs
            if script_type(BitcoinAddress(output.script)) is not None
        } - named
        before = {id(raw) for raw in self.raws}
        self.query_naming(paid)
        self.signed()
        keys = {
            r.key
            for raw in self.raws
            if id(raw) not in before and isinstance(r := self.check(raw), AddressRecord)
        }
        if keys:
            published = (fuzz.PUBLICATION_KIND, DELETION_REQUEST)
            self.query([Filter(kinds=published, authors=tuple(sorted(keys)))])
        # Steps 6 and 7: the kept copies, then the View, with the blocks on
        # the best chain confirming.
        self.raws += kept
        confirmed: set[Txid] | None = set()
        if tip is None:
            confirmed = None
        else:
            statuses: dict[BlockHash, bool] = {}
            for found in transactions.values():
                block = found.block
                if block is None or block in statuses:
                    continue
                try:
                    statuses[block] = self.client.chain_server.in_best_chain(
                        block, left(self.until)
                    )
                except FuzzError, OSError:
                    confirmed = None
                    missed_chain = True
                    break
            if confirmed is not None:
                confirmed = {
                    txid
                    for txid, found in transactions.items()
                    if found.block is not None and statuses.get(found.block, False)
                }
        answered = self.view(transactions.values(), confirmed)
        named_by = (record_address(raw, chain) for raw in self.unchecked.values())
        past = [address for address in named_by if address is not None]
        missed = Missed(
            chain_server=missed_chain,
            relays=tuple(dict.fromkeys(self.missed_relays)),
            addresses=tuple(dict.fromkeys([*missed_addresses, *past, *self.cut_short])),
            txids=tuple(missed_txids),
            coordinates=tuple(dict.fromkeys([*unfollowed, *self.capped])),
            keys=tuple(dict.fromkeys(self.capped_keys)),
        )
        return Reading(answered, missed)

    def view(self, found: Iterable[ChainTx], confirmed: set[Txid] | None) -> View:
        unique: dict[str, SignedEvent] = {}
        for signed in self.signed():
            unique.setdefault(signed.id, signed)
        transactions = [tx.transaction for tx in found]
        return view(self.client.chain, unique.values(), transactions, confirmed)

    def follow_sets(self, sets: list[Coordinate]) -> list[Coordinate]:
        """Read each set's items a level at a time, skipping coordinates
        already read (Fuzz Publishing, Publication List); the coordinates left unread in time."""
        read = set(sets)
        while True:
            items = [
                item
                for found in self.signed()
                if isinstance(found, NostrSet)
                for item in found.items
                if item not in read
            ]
            wanted = list(dict.fromkeys(items))
            if not wanted:
                return []
            if left(self.until) <= 0:
                return wanted
            read.update(wanted)
            self.query(item_filters(wanted))


def step_two(
    publishers: Sequence[Key], patrons: Sequence[Key], sets: Sequence[Coordinate]
) -> list[Filter]:
    """Step 2 of a read: the publishers' address records, publications and
    kind 5s, the patrons' proofs, and each set's filters."""
    filters = []
    if publishers:
        kinds = (fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, DELETION_REQUEST)
        filters.append(Filter(kinds=kinds, authors=tuple(publishers)))
    if patrons:
        filters.append(Filter(kinds=(fuzz.PATRON_PROOF_KIND,), authors=tuple(patrons)))
    return filters + set_filters(sets)


def owners(
    publishers: Sequence[Key], patrons: Sequence[Key], sets: Sequence[Coordinate]
) -> list[Key]:
    """The keys whose write relays step 2 reads: the publishers, the
    patrons and each set's key, each once."""
    return list(dict.fromkeys([*publishers, *patrons, *(parts_of(at)[1] for at in sets)]))


def set_filters(sets: Iterable[Coordinate]) -> list[Filter]:
    """For each set coordinate, the set and its key's deletion requests naming it."""
    found = []
    for at in sets:
        kind, key, d = parts_of(at)
        found.append(Filter(kinds=(kind,), authors=(key,), tags=(("d", (d,)),)))
        found.append(Filter(kinds=(DELETION_REQUEST,), authors=(key,), tags=(("a", (at,)),)))
    return found


def item_filters(items: Iterable[Coordinate]) -> list[Filter]:
    """The filter of each coordinate, by kind, author and d."""
    return [
        Filter(kinds=(kind,), authors=(key,), tags=(("d", (d,)),))
        for kind, key, d in (parts_of(at) for at in items)
    ]


def records_naming(addresses: Iterable[BitcoinAddress], chain: BitcoinNetwork) -> list[Filter]:
    """The filter of every address record whose i tag names one of addresses,
    bech32 in lower case (Fuzz Publishing, One Bitcoin Address Per Key)."""
    texts = sorted(ADDRESS_TAG + address_text(a, chain) for a in addresses)
    if not texts:
        return []
    return [Filter(kinds=(fuzz.ADDRESS_KIND,), tags=(("i", tuple(texts)),))]
