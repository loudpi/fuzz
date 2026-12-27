"""fuzz.Kept against a fake kept loop, fake relays and a fake chain server,
with the memory store: what it follows on each relay, a read answered from
the store with no live read, values over a cap or a REQ budget read live,
relays not caught up and keys a cap dropped in missed, sends kept, follow
and unfollow, the outbox, the chain reads an update makes, start and stop,
and the lag report; and on a file store, a read after a restart answered
from the file with the chain server down."""

import asyncio
import hashlib
import math
import tempfile
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from dataclasses import fields
from pathlib import Path
from typing import ClassVar
from unittest import mock

from nostr_sdk import Keys

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import drafts, keep
from loudpi.fuzz import kept as mode
from loudpi.fuzz.adapters import _reqs as reqs
from loudpi.fuzz.adapters.kept import Status
from loudpi.fuzz.client import Client, Missed, Reading
from loudpi.fuzz.drafts import Draft
from loudpi.fuzz.file import FileStore
from loudpi.fuzz.keep import Caps
from loudpi.fuzz.kept import Lag, RelayLag
from loudpi.fuzz.kept_chain import ChainLag
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model import terms
from loudpi.fuzz.model.chain import Transaction
from loudpi.fuzz.model.events import held, record_message
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    BlockHash,
    FileHash,
    FuzzError,
    Key,
    RefusedError,
    Sats,
    Seconds,
    Txid,
    address_text,
    coordinate_of,
)
from loudpi.fuzz.network import GENESIS, relay_url
from loudpi.fuzz.ports import (
    CAP,
    Added,
    ChainTx,
    Filter,
    Head,
    History,
    Outcome,
    Refused,
    RelayAnswer,
    Store,
)
from loudpi.fuzz.ports import Follows as Followed
from loudpi.fuzz.signers import NsecSigner
from loudpi.fuzz.wallets import WifWallet
from loudpi.fuzz.wire import Output

from .test_signers import wif

READ, WRITE, OUT = "ws://read.example", "ws://write.example", "ws://out.example"
ADDR, PUB, PROOF = fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND
DELETION, RELAY_LIST = 5, 10002
PROFILE, MUTES, FILES, SET = 0, 10000, 10063, 30003
TIP = BlockHash("11" * 32)

type Raw = dict[str, object]


def file(n: int) -> FileHash:
    return FileHash(hashlib.sha256(f"file {n}".encode()).hexdigest())


def address(n: int) -> BitcoinAddress:
    """A P2WPKH address no key holds."""
    return BitcoinAddress(b"\x00\x14" + hashlib.sha256(f"address {n}".encode()).digest()[:20])


def paying(n: int, *addresses: BitcoinAddress) -> ChainTx:
    """A confirmed transaction at height n paying each address."""
    outputs = tuple(Output(bytes(a), Sats(1000)) for a in addresses)
    txid = Txid(hashlib.sha256(f"tx {n}".encode()).hexdigest())
    return ChainTx(Transaction(txid, outputs, ()), BlockHash("22" * 32), n)


def text(a: BitcoinAddress) -> str:
    return "bitcoin:address:" + address_text(a, "regtest")


class Party:
    """A Nostr key and a Bitcoin address of its own, on regtest."""

    def __init__(self) -> None:
        self.signer = NsecSigner(Keys.generate().secret_key().to_hex())
        self.key = self.signer.key
        self.wallet = WifWallet(wif(), "regtest")
        self.address = self.wallet.bitcoin_address

    def sign(self, draft: Draft, at: int = 1) -> Raw:
        return self.signer.sign(draft.unsigned(self.key, Seconds(at)))

    def record(self, at: int = 1, wallet: WifWallet | None = None) -> Raw:
        """The key's address record, for wallet's address, its own by default."""
        wallet = self.wallet if wallet is None else wallet
        signature = wallet.sign_message(record_message(self.key))
        named = address_text(wallet.bitcoin_address, "regtest")
        return self.sign(drafts.address_record(named, signature, "regtest"), at)

    def publication(self, n: int, at: int = 1) -> Raw:
        return self.sign(drafts.publication(file(n)), at)


class Chain:
    """A chain server of regtest that answers each history and each head,
    whole, from histories and each transaction from txs, noting each txid
    asked and the name of each call; with down, each call fails. first is
    the genesis it serves."""

    def __init__(self) -> None:
        self.first = GENESIS["regtest"]
        # Whether its best chain holds any block asked of it.
        self.holds = True
        self.histories: dict[bytes, tuple[ChainTx, ...]] = {}
        self.txs: dict[Txid, ChainTx] = {}
        self.asked: list[Txid] = []
        self.calls: list[str] = []
        self.down = False

    def note(self, name: str) -> None:
        self.calls.append(name)
        if self.down:
            raise FuzzError("down")

    def genesis(self, timeout: float) -> BlockHash:
        self.note("genesis")
        return self.first

    def tip(self, timeout: float) -> BlockHash:
        self.note("tip")
        return TIP

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool:
        self.note("in_best_chain")
        return self.holds

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> History:
        self.note("history")
        return History(self.histories.get(address, ()), True)

    def head(self, address: BitcoinAddress, kept: History | None, timeout: float) -> Head:
        self.note("head")
        found = self.histories.get(address, ())
        pool = tuple(tx for tx in found if tx.block is None)
        return Head(pool, tuple(tx for tx in found if tx.block is not None), True, True)

    def transaction(self, txid: Txid, timeout: float) -> ChainTx | None:
        self.note("transaction")
        self.asked.append(txid)
        return self.txs.get(txid)

    def header(self, block: BlockHash, timeout: float) -> bytes:
        self.note("header")
        return bytes(80)

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        raise NotImplementedError


class Served:
    """Relays that answer from events, each filter at most cap of the
    newest, and accept each event sent, or refuse it."""

    def __init__(self, events: Sequence[Raw]) -> None:
        self.events = list(events)
        self.asked: list[tuple[Filter, ...]] = []
        self.accept = True

    def query(
        self,
        filters: Sequence[Filter],
        relays: Sequence[str],
        *,
        outbox: Sequence[Key],
        timeout: float,
        cap: int = CAP,
        named: Sequence[str] = (),
    ) -> RelayAnswer:
        self.asked.append(tuple(filters))
        found: dict[object, Raw] = {}
        for filter in filters:
            matched = [e for e in self.events if keep.matches(filter, e)]
            found.update((e["id"], e) for e in keep.ranked(matched)[:cap])
        return RelayAnswer(tuple(found.values()), ())

    def send(
        self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
    ) -> tuple[Outcome, ...]:
        if self.accept:
            self.events.append(dict(event))
        return tuple(Outcome(r, "accepted" if self.accept else "refused", "") for r in relays)


class Loop:
    """The kept loop, faked: the filters followed on each relay, the relays
    caught up, the time each was last caught up, the relays whose last
    catch-up used NIP-77, the items and seconds paging could not read whole
    on each relay, and the items over each relay's REQ budget. With auto,
    each relay is caught up once followed; with late, each relay followed is
    caught up at the late-th status call."""

    made: ClassVar[list[Loop]] = []

    def __init__(
        self,
        store: Store,
        chain: str,
        *,
        loopback: bool = False,
        extra: Callable[[Mapping[str, object]], bool] | None = None,
    ) -> None:
        self.store = store
        self.extra = extra
        self.on: dict[str, tuple[Filter, ...]] = {}
        self.up: set[str] = set()
        self.left: dict[str, frozenset[str]] = {}
        self.last: dict[str, float] = {}
        self.negentropy: set[str] = set()
        self.unsure: dict[str, tuple[tuple[str, int], ...]] = {}
        self.errors: dict[str, tuple[str, float]] = {}
        self.auto = False
        self.late = 0
        self.running = False
        Loop.made.append(self)

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def follow(self, relay: str, filters: Sequence[Filter]) -> None:
        url = relay_url(relay) or relay
        if filters:
            self.on[url] = tuple(filters)
            if self.auto:
                self.up.add(url)
        else:
            self.on.pop(url, None)

    def status(self) -> tuple[Status, ...]:
        if self.late:
            self.late -= 1
            self.up = set(self.on) if not self.late else self.up
        found = []
        for url in self.on:
            up, left = url in self.up, self.left.get(url, frozenset())
            used, unsure = url in self.negentropy, self.unsure.get(url, ())
            last = self.last.get(url)
            error, at = self.errors.get(url, (None, None))
            found.append(
                Status(url, up, up, last, used, len(left), unsure, error, left=left, error_at=at)
            )
        return tuple(found)

    def deliver(self, events: Sequence[Raw]) -> None:
        """The events a followed filter matches, into the store."""
        filters = [f for followed in self.on.values() for f in followed]
        self.store.add([e for e in events if any(keep.matches(f, e) for f in filters)])


class Rig:
    """A Client on fake relays and a fake chain server, and its Kept on a
    fake loop and a memory store."""

    def __init__(
        self,
        events: Sequence[Raw],
        *,
        caps: Caps | None = None,
        publishers: Sequence[str] = (),
        patrons: Sequence[str] = (),
        sets: Sequence[str] = (),
        kinds: Sequence[int] = (),
        filters: Sequence[Filter] = (),
        store: Store | None = None,
        network: str = "regtest",
    ) -> None:
        self.chain = Chain()
        self.relays = Served(events)
        self.client = Client(
            chain=network,
            chain_server=self.chain,
            read_relays=[READ],
            write_relays=[WRITE],
            relays=self.relays,
        )
        with mock.patch.object(mode, "Loop", Loop):
            self.kept = mode.Kept(
                self.client,
                publishers=publishers,
                patrons=patrons,
                sets=sets,
                kinds=kinds,
                filters=filters,
                store=MemoryStore(caps) if store is None else store,
                caps=caps,
            )
        self.loop = Loop.made[-1]

    def settle(self) -> None:
        """Deliver and update until what is followed holds still, every
        relay followed then caught up."""
        for _ in range(10):
            self.loop.deliver(self.relays.events)
            if not self.kept._update():
                self.loop.up = set(self.loop.on)
                return
        raise AssertionError("what is followed did not hold still")

    def read(
        self,
        *,
        publishers: Sequence[str] = (),
        patrons: Sequence[str] = (),
        sets: Sequence[str] = (),
    ) -> tuple[Reading, list[tuple[Filter, ...]]]:
        """A read of kept.client, and the live queries it made."""
        before = len(self.relays.asked)
        found = self.kept.client.read(
            publishers=publishers, patrons=patrons, sets=sets, timeout=5.0
        )
        return found, self.relays.asked[before:]


def seen(reading: Reading) -> dict[str, object]:
    """The View's fields, each tuple as a set."""
    view = reading.view
    found = {f.name: getattr(view, f.name) for f in fields(view)}
    return {name: frozenset(v) if isinstance(v, tuple) else v for name, v in found.items()}


class Reads(unittest.TestCase):
    def test_a_publisher_whose_history_pays_many_addresses_is_read_from_the_store(
        self,
    ) -> None:
        p, a, b = Party(), Party(), Party()
        events = [p.record(), p.publication(1), a.record(), a.publication(2)]
        events += [b.record(), b.publication(3)]
        rig = Rig(events, publishers=[p.key])
        many = [address(n) for n in range(60)]
        old, new = paying(1, b.address, *many[30:]), paying(2, a.address, *many[:30])
        rig.chain.histories[p.address] = (new, old)
        live = rig.client.read(publishers=[p.key], timeout=5.0)
        rig.settle()
        found, asked = rig.read(publishers=[p.key])
        self.assertEqual(asked, [])
        self.assertEqual(found.missed, Missed())
        self.assertEqual(seen(found), seen(live))
        self.assertTrue(terms.is_publisher(found.view, a.key))
        self.assertTrue(terms.is_publisher(found.view, b.key))

    def test_a_read_of_kept_client_makes_no_chain_call(self) -> None:
        p, q, a, b = Party(), Party(), Party(), Party()
        proof_tx = paying(3, b.address)
        proof = q.sign(drafts.patron_proof(proof_tx.transaction.txid))
        events = [p.record(), a.record(), b.record(), proof, a.publication(1)]
        rig = Rig(events, publishers=[p.key], patrons=[q.key])
        rig.chain.histories[p.address] = (paying(1, a.address),)
        rig.chain.txs[proof_tx.transaction.txid] = proof_tx
        live = rig.client.read(publishers=[p.key], patrons=[q.key], timeout=5.0)
        rig.settle()
        rig.chain.calls.clear()
        found = rig.kept.client.read(publishers=[p.key], patrons=[q.key], timeout=5.0)
        self.assertEqual(rig.chain.calls, ["genesis"])
        rig.kept.client.read(publishers=[p.key], patrons=[q.key], timeout=5.0)
        self.assertEqual(rig.chain.calls, ["genesis"])
        self.assertEqual(seen(found), seen(live))
        self.assertEqual(found.missed, Missed())

    def test_paid_addresses_and_keys_over_their_caps_are_read_live(self) -> None:
        p, a, b, c = Party(), Party(), Party(), Party()
        events = [p.record(), a.record(at=1), c.record(at=2, wallet=a.wallet), b.record()]
        events += [a.publication(1), b.publication(2), c.publication(3)]
        rig = Rig(events, publishers=[p.key], caps=Caps(paid=1, paid_keys=1))
        rig.chain.histories[p.address] = (paying(2, a.address), paying(1, b.address))
        live = rig.client.read(publishers=[p.key], timeout=5.0)
        rig.settle()
        self.assertEqual(
            rig.loop.on[READ],
            (
                Filter(kinds=(ADDR, PUB, DELETION), authors=(p.key,)),
                Filter(kinds=(RELAY_LIST,), authors=(p.key,)),
                Filter(kinds=(ADDR,), tags=(("i", (text(p.address),)),)),
                Filter(kinds=(ADDR,), tags=(("i", (text(a.address),)),)),
                Filter(kinds=(PUB, DELETION), authors=(a.key,)),
            ),
        )
        found, asked = rig.read(publishers=[p.key])
        published = Filter(kinds=(PUB, DELETION), authors=tuple(sorted((b.key, c.key))))
        self.assertEqual(
            asked, [(Filter(kinds=(ADDR,), tags=(("i", (text(b.address),)),)),), (published,)]
        )
        self.assertEqual(seen(found), seen(live))
        self.assertIsNone(terms.bitcoin_address_of(found.view, a.key))

    def test_a_relay_not_caught_up_is_missed_and_a_value_over_its_budget_read_live(
        self,
    ) -> None:
        p, q = Party(), Party()
        events = [p.publication(1), q.publication(2)]
        rig = Rig(events, publishers=[p.key, q.key])
        rig.settle()
        rig.loop.up.clear()
        found, asked = rig.read(publishers=[p.key])
        self.assertEqual((found.missed.relays, asked), ((READ,), []))
        rig.loop.up.add(READ)
        asked_q = Filter(kinds=(ADDR, PUB, DELETION), authors=(q.key,))
        rig.loop.left[READ] = frozenset({reqs.name(asked_q)})
        found, asked = rig.read(publishers=[p.key, q.key])
        self.assertEqual(asked, [(asked_q,)])
        self.assertEqual(len(found.view.publications), 2)
        self.assertEqual(found.missed, Missed())

    def test_a_key_or_coordinate_a_cap_dropped_is_named_in_missed(self) -> None:
        p, q = Party(), Party()
        kind5 = [p.sign(Draft(DELETION, (("e", f"{n:064x}"),), ""), n) for n in (1, 2)]
        events = [p.publication(1, at=1), p.publication(2, at=2), *kind5, q.publication(3)]
        caps = Caps(publications=1, deletions=1)
        rig = Rig(events, publishers=[p.key, q.key], caps=caps)
        rig.settle()
        found, asked = rig.read(publishers=[p.key])
        self.assertEqual(asked, [])
        self.assertEqual(found.missed.keys, (p.key,))
        self.assertEqual(found.missed.coordinates, (coordinate_of(PUB, p.key, file(1)),))
        found, _ = rig.read(publishers=[q.key])
        self.assertEqual(found.missed, Missed())

    def test_a_filter_with_a_relay_named_is_read_live(self) -> None:
        p = Party()
        rig = Rig([p.publication(1)], publishers=[p.key])
        rig.settle()
        asked = Filter(kinds=(PUB,), authors=(p.key,))
        rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0)
        self.assertEqual(rig.relays.asked, [])
        rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0, named=[WRITE])
        self.assertEqual(rig.relays.asked, [(asked,)])

    def test_an_event_refused_as_too_large_is_said_by_the_store_s_report(self) -> None:
        p = Party()
        store = MemoryStore()
        rig = Rig([p.publication(1)], publishers=[p.key], store=store)
        rig.settle()
        asked = Filter(kinds=(PUB,), authors=(p.key,))
        before = rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0)
        self.assertEqual(before.reports, ())
        store.refuse([Refused("c" * 64, 4, f"{PUB}:{p.key}:{'c' * 64}", too_large=True)])
        found = rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0)
        (report,) = found.reports
        self.assertEqual(
            (report.relay, report.eose, report.too_large), ("kept", True, ((PUB, p.key),))
        )
        self.assertEqual(found.missed, ())
        self.assertEqual(rig.relays.asked, [])

    def test_a_filter_s_own_limit_the_store_fills_misses_the_relays_asked(self) -> None:
        p = Party()
        rig = Rig([p.publication(1, at=1), p.publication(2, at=2)], publishers=[p.key])
        rig.settle()
        asked = Filter(kinds=(PUB,), authors=(p.key,), limit=1)
        found = rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0)
        self.assertEqual((len(found.events), found.missed), (1, (READ,)))

    def test_coordinates_a_cap_dropped_past_the_bound_of_a_key_name_the_key(self) -> None:
        p = Party()
        events = [p.publication(n, at=n) for n in range(1, 5)]
        rig = Rig(events, publishers=[p.key], caps=Caps(publications=1))
        with mock.patch.object(mode, "_DROPPED", 2):
            rig.settle()
        found, _ = rig.read(publishers=[p.key])
        self.assertEqual(found.missed.keys, (p.key,))
        self.assertEqual(len(found.missed.coordinates), 2)


class Sends(unittest.TestCase):
    def test_an_event_a_relay_accepted_is_kept_and_one_refused_is_not(self) -> None:
        p, q = Party(), Party()
        rig = Rig([], publishers=[p.key])
        rig.settle()
        rig.kept.client.publish(drafts.publication(file(1)), p.signer, timeout=5.0)
        found, asked = rig.read(publishers=[p.key])
        self.assertEqual((len(found.view.publications), asked), (1, []))
        rig.relays.accept = False
        rig.kept.client.publish(drafts.publication(file(2)), p.signer, timeout=5.0)
        found, _ = rig.read(publishers=[p.key])
        self.assertEqual(len(found.view.publications), 1)
        rig.relays.accept = True
        rig.kept.client.publish(drafts.publication(file(3)), q.signer, timeout=5.0)
        self.assertEqual(rig.kept._store.events([Filter(kinds=(PUB,), authors=(q.key,))]), ())


class Follows(unittest.TestCase):
    def test_follow_and_unfollow_change_what_each_relay_follows(self) -> None:
        p, q = Party(), Party()
        rig = Rig([], publishers=[p.key])
        rig.settle()
        rig.kept.follow(patrons=[q.key])
        rig.settle()
        self.assertIn(Filter(kinds=(PROOF,), authors=(q.key,)), rig.loop.on[READ])
        rig.kept.unfollow(publishers=[p.key], patrons=[q.key])
        rig.settle()
        self.assertEqual(rig.loop.on, {})
        with self.assertRaises(RefusedError):
            rig.kept.follow(publishers=p.key)

    def test_a_set_s_items_are_followed_a_level_at_a_time(self) -> None:
        p, q = Party(), Party()
        inner = coordinate_of(30003, q.key, "inner")
        listed = coordinate_of(PUB, q.key, file(1))
        top = p.sign(Draft(30003, (("d", "top"), ("a", inner)), ""))
        below = q.sign(Draft(30003, (("d", "inner"), ("a", listed)), ""))
        rig = Rig([top, below, q.publication(1)], sets=[coordinate_of(30003, p.key, "top")])
        rig.settle()
        for at in (inner, listed):
            kind, d = int(at.split(":")[0]), at.split(":", 2)[2]
            item = Filter(kinds=(kind,), authors=(q.key,), tags=(("d", (d,)),))
            self.assertIn(item, rig.loop.on[READ])
        found, asked = rig.read(sets=[coordinate_of(30003, p.key, "top")])
        self.assertEqual((len(found.view.publications), len(found.view.sets), asked), (1, 2, []))

    def test_a_key_s_write_relays_follow_its_own_step_2_items(self) -> None:
        p, q = Party(), Party()
        lists = p.sign(Draft(RELAY_LIST, (("r", OUT),), ""))
        rig = Rig([lists, p.publication(1)], publishers=[p.key, q.key])
        rig.settle()
        self.assertEqual(rig.loop.on[OUT], (Filter(kinds=(ADDR, PUB, DELETION), authors=(p.key,)),))
        self.assertIn(Filter(kinds=(RELAY_LIST,), authors=(p.key, q.key)), rig.loop.on[READ])
        rig.loop.up.discard(OUT)
        found, asked = rig.read(publishers=[p.key])
        self.assertEqual((found.missed.relays, asked), ((OUT,), []))
        rig.loop.up.add(OUT)
        own = Filter(kinds=(ADDR, PUB, DELETION), authors=(p.key,))
        rig.loop.left[OUT] = frozenset({reqs.name(own)})
        found, asked = rig.read(publishers=[p.key])
        self.assertEqual((found.missed.relays, asked), ((OUT,), []))
        found, _ = rig.read(publishers=[q.key])
        self.assertEqual(found.missed, Missed())

    def test_an_update_checks_no_event_twice_and_reads_no_publication(self) -> None:
        p = Party()
        rig = Rig([p.record(), *(p.publication(n) for n in range(5))], publishers=[p.key])
        rig.settle()
        with mock.patch.object(mode, "held", wraps=held) as checked:
            rig.loop.deliver([p.publication(9)])
            rig.kept._update()
        self.assertEqual(checked.call_count, 0)

    def test_the_newest_transactions_fill_the_paid_cap_in_any_order_given(self) -> None:
        p, a, b = Party(), Party(), Party()
        rig = Rig([p.record(), a.record(), b.record()], publishers=[p.key], caps=Caps(paid=1))
        rig.chain.histories[p.address] = (paying(1, b.address), paying(2, a.address))
        rig.settle()
        self.assertIn(Filter(kinds=(ADDR,), tags=(("i", (text(a.address),)),)), rig.loop.on[READ])

    def test_each_proof_is_read_once_and_one_not_given_once_per_tip_read(self) -> None:
        q, a, b = Party(), Party(), Party()
        old, new, unknown = paying(1, a.address), paying(2, b.address), Txid("33" * 32)
        proofs = [
            q.sign(drafts.patron_proof(tx), at)
            for at, tx in ((1, old.transaction.txid), (2, new.transaction.txid), (3, unknown))
        ]
        rig = Rig([*proofs, a.record(), b.record()], patrons=[q.key], caps=Caps(paid=1))
        rig.chain.txs = {tx.transaction.txid: tx for tx in (old, new)}
        rig.settle()
        rig.kept.follow()
        rig.kept._update()
        self.assertEqual(rig.chain.asked, [unknown, new.transaction.txid, old.transaction.txid])
        self.assertIn(Filter(kinds=(ADDR,), tags=(("i", (text(b.address),)),)), rig.loop.on[READ])


class Extra(unittest.TestCase):
    """The filters a program names beside the Fuzz kinds."""

    def test_kinds_of_each_followed_key_are_followed_and_read_from_the_store(self) -> None:
        p, s, other = Party(), Party(), Party()
        mine = coordinate_of(SET, s.key, "mine")
        profile, files = p.sign(Draft(PROFILE, (), "{}")), p.sign(Draft(FILES, (), ""))
        books = p.sign(Draft(SET, (("d", "books"),), ""))
        events = [profile, files, books, s.sign(Draft(SET, (("d", "mine"),), ""))]
        events += [s.sign(Draft(PROFILE, (), "{}")), other.sign(Draft(PROFILE, (), "{}"))]
        rig = Rig(events, publishers=[p.key], sets=[mine], kinds=[PROFILE, FILES, SET])
        rig.settle()
        named = [Filter(kinds=(k,), authors=(p.key, s.key)) for k in (PROFILE, FILES, SET)]
        self.assertEqual(list(rig.loop.on[READ][-3:]), named)
        asked = [
            Filter(kinds=(PROFILE, FILES), authors=(p.key, s.key)),
            Filter(kinds=(SET,), authors=(p.key,), tags=(("d", ("books",)),)),
        ]
        found = rig.kept.relays.query(asked, [READ], outbox=[], timeout=5.0)
        self.assertEqual(rig.relays.asked, [])
        self.assertEqual(found.missed, ())
        self.assertEqual(
            {e["id"] for e in found.events}, {e["id"] for e in events[:3] + events[4:5]}
        )
        theirs = Filter(kinds=(PROFILE,), authors=(other.key,))
        found = rig.kept.relays.query([theirs], [READ], outbox=[], timeout=5.0)
        self.assertEqual(rig.relays.asked, [(theirs,)])
        self.assertEqual(len(found.events), 1)

    def test_filters_of_other_keys_are_followed_until_unfollowed(self) -> None:
        p, c = Party(), Party()
        curation = Filter(kinds=(SET, MUTES), authors=(c.key,))
        events = [c.sign(Draft(SET, (("d", "picks"),), "")), c.sign(Draft(MUTES, (), ""))]
        rig = Rig([*events, c.publication(1)], publishers=[p.key], filters=[curation])
        rig.settle()
        self.assertIn(curation, rig.loop.on[READ])
        found = rig.kept.relays.query([curation], [READ], outbox=[], timeout=5.0)
        self.assertEqual((rig.relays.asked, found.missed), ([], ()))
        self.assertEqual({e["id"] for e in found.events}, {e["id"] for e in events})
        reading, asked = rig.read(publishers=[p.key])
        self.assertEqual((reading.view.publications, asked), ((), []))
        rig.kept.unfollow(filters=[curation])
        rig.settle()
        self.assertNotIn(curation, rig.loop.on[READ])
        rig.kept.relays.query([curation], [READ], outbox=[], timeout=5.0)
        self.assertEqual(rig.relays.asked, [(curation,)])

    def test_follow_adds_kinds_and_filters_and_unfollow_takes_them_out(self) -> None:
        p, c = Party(), Party()
        rig = Rig([], publishers=[p.key])
        rig.settle()
        mutes = Filter(kinds=(MUTES,), authors=(c.key,))
        rig.kept.follow(kinds=[PROFILE], filters=[mutes])
        rig.settle()
        self.assertIn(Filter(kinds=(PROFILE,), authors=(p.key,)), rig.loop.on[READ])
        self.assertIn(mutes, rig.loop.on[READ])
        rig.kept.unfollow(kinds=[PROFILE], filters=[mutes])
        rig.settle()
        self.assertEqual(rig.loop.on[READ][-1], Filter(kinds=(RELAY_LIST,), authors=(p.key,)))

    def test_kinds_alone_follow_nothing_until_a_key_is_named(self) -> None:
        rig = Rig([], kinds=[PROFILE])
        rig.settle()
        self.assertEqual(rig.loop.on, {})

    def test_a_filter_that_names_no_kind_or_no_key_or_reads_by_id_or_time_is_refused(
        self,
    ) -> None:
        k = Party().key
        rig = Rig([])
        for bad in (
            Filter(kinds=(), authors=(k,)),
            Filter(kinds=(PROFILE,)),
            Filter(kinds=(PROFILE,), authors=(Key("not a key"),)),
            Filter(kinds=(PROFILE,), authors=(k,), ids=("a" * 64,)),
            Filter(kinds=(PROFILE,), authors=(k,), since=1),
            Filter(kinds=(PROFILE,), authors=(k,), until=1),
            Filter(kinds=(PROFILE,), authors=(k,), limit=1),
            Filter(kinds=(70000,), authors=(k,)),
        ):
            with self.subTest(bad), self.assertRaises(RefusedError):
                rig.kept.follow(filters=[bad])
        for kinds in ([-1], [65536], [True], "0"):
            with self.subTest(kinds), self.assertRaises(RefusedError):
                rig.kept.follow(kinds=kinds)  # type: ignore[arg-type]
        with self.assertRaises(RefusedError):
            rig.kept.follow(filters=Filter(kinds=(PROFILE,), authors=(k,)))  # type: ignore[arg-type]

    def test_a_filter_not_built_of_tuples_or_with_a_tag_named_badly_is_refused(self) -> None:
        k = Party().key
        bad: list[object] = [
            Filter(kinds=[PROFILE], authors=(k,)),  # type: ignore[arg-type]
            Filter(kinds=(PROFILE,), authors=[k]),  # type: ignore[arg-type]
            Filter(kinds=(SET,), authors=(k,), tags=(("d", "books"),)),  # type: ignore[arg-type]
            Filter(kinds=(SET,), authors=(k,), tags=[("d", ("books",))]),  # type: ignore[arg-type]
            Filter(kinds=(SET,), authors=(k,), tags=(("d", (1,)),)),  # type: ignore[arg-type]
            Filter(kinds=(SET,), authors=(k,), tags=(("d", ("a",)), ("d", ("b",)))),
            Filter(kinds=(SET,), authors=(k,), tags=(("é", ("a",)),)),
            {"kinds": [PROFILE], "authors": [k]},
            "abc",
        ]
        rig = Rig([])
        for one in bad:
            with self.subTest(one), self.assertRaises(RefusedError):
                rig.kept.follow(filters=[one])  # type: ignore[list-item]
        with self.assertRaises(RefusedError):
            rig.kept.follow(filters="abc")  # type: ignore[arg-type]

    def test_a_named_filter_of_an_outbox_key_whose_relay_list_is_not_followed_is_read_live(
        self,
    ) -> None:
        p, c = Party(), Party()
        lists = c.sign(Draft(RELAY_LIST, (("r", OUT),), ""))
        mutes = Filter(kinds=(MUTES,), authors=(c.key,))
        rig = Rig([lists, c.sign(Draft(MUTES, (), ""))], publishers=[p.key], filters=[mutes])
        rig.settle()
        found = rig.kept.relays.query([mutes], [READ], outbox=[], timeout=5.0)
        self.assertEqual((rig.relays.asked, len(found.events)), ([], 1))
        found = rig.kept.relays.query([mutes], [READ], outbox=[c.key], timeout=5.0)
        self.assertEqual((rig.relays.asked, len(found.events)), ([(mutes,)], 1))

    def test_a_tagged_read_of_several_keys_whose_kind_is_followed_is_read_from_the_store(
        self,
    ) -> None:
        p, q = Party(), Party()
        books = [k.sign(Draft(SET, (("d", "books"),), "")) for k in (p, q)]
        rig = Rig(books, publishers=[p.key, q.key], kinds=[SET])
        rig.settle()
        asked = Filter(kinds=(SET,), authors=(p.key, q.key), tags=(("d", ("books",)),))
        found = rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0)
        self.assertEqual((rig.relays.asked, found.missed), ([], ()))
        self.assertEqual({e["id"] for e in found.events}, {e["id"] for e in books})

    def test_a_kind_named_more_leaves_the_items_of_the_other_kinds_as_they_were(self) -> None:
        p = Party()
        rig = Rig([], publishers=[p.key], kinds=[PROFILE])
        rig.settle()
        before = set(rig.loop.on[READ])
        rig.kept.follow(kinds=[FILES])
        rig.settle()
        self.assertLessEqual(before, set(rig.loop.on[READ]))
        self.assertIn(Filter(kinds=(FILES,), authors=(p.key,)), rig.loop.on[READ])

    def test_full_stays_while_the_program_names_more_and_clears_once_it_names_less(
        self,
    ) -> None:
        a, b = Party().key, Party().key
        recorded = mode._Recorded(MemoryStore())

        def follow(*extra: Filter) -> bool:
            recorded.full = True
            recorded.follow(Followed(extra=frozenset(extra)))
            return recorded.full

        d = (("d", ("x",)),)
        self.assertTrue(follow(Filter(kinds=(PROFILE,), authors=(a,), tags=d)))
        self.assertTrue(follow(Filter(kinds=(PROFILE,), authors=(a,))))
        self.assertTrue(follow(Filter(kinds=(PROFILE,), authors=(a, b))))
        self.assertTrue(follow(Filter(kinds=(PROFILE, FILES), authors=(a, b))))
        self.assertTrue(
            follow(Filter(kinds=(PROFILE,), authors=(a, b)), Filter(kinds=(FILES,), authors=(a, b)))
        )
        self.assertFalse(follow(Filter(kinds=(PROFILE,), authors=(a, b))))
        self.assertFalse(follow(Filter(kinds=(PROFILE,), authors=(b,))))
        self.assertFalse(follow(Filter(kinds=(PROFILE,), authors=(b,), tags=(("d", ("x", "y")),))))
        self.assertFalse(follow(Filter(kinds=(PROFILE,), authors=(b,), tags=(("d", ("y",)),))))
        self.assertFalse(
            follow(Filter(kinds=(PROFILE,), authors=(b,), tags=(("d", ("y",)), ("t", ("z",)))))
        )
        self.assertTrue(follow(Filter(kinds=(PROFILE,), authors=(b,), tags=(("t", ("z",)),))))
        self.assertTrue(follow(Filter(kinds=(PROFILE,), authors=(b,), tags=(("t", ("z", "w")),))))

    def test_a_key_named_more_with_kinds_named_keeps_full(self) -> None:
        p, q = Party(), Party()
        rig = Rig([], publishers=[p.key], kinds=[PROFILE])
        rig.settle()
        rig.kept._store.full = True
        rig.kept.follow(publishers=[q.key])
        rig.settle()
        self.assertTrue(rig.kept.lag().full)

    def test_an_extra_event_a_relay_accepted_is_kept(self) -> None:
        p = Party()
        rig = Rig([], publishers=[p.key], kinds=[PROFILE])
        rig.settle()
        profile = p.sign(Draft(PROFILE, (), "{}"))
        rig.kept.relays.send(profile, [WRITE], timeout=5.0)
        named = Filter(kinds=(PROFILE,), authors=(p.key,))
        self.assertEqual([e["id"] for e in rig.kept._store.events([named])], [profile["id"]])

    def test_a_key_s_write_relays_follow_its_extra_items(self) -> None:
        p, c = Party(), Party()
        lists = p.sign(Draft(RELAY_LIST, (("r", OUT),), ""))
        mutes = Filter(kinds=(MUTES,), authors=(c.key,))
        rig = Rig([lists], publishers=[p.key], kinds=[PROFILE], filters=[mutes])
        rig.settle()
        own = Filter(kinds=(ADDR, PUB, DELETION), authors=(p.key,))
        self.assertEqual(rig.loop.on[OUT], (own, Filter(kinds=(PROFILE,), authors=(p.key,))))
        rig.loop.up.discard(OUT)
        profile = Filter(kinds=(PROFILE,), authors=(p.key,))
        found = rig.kept.relays.query([profile], [READ], outbox=[p.key], timeout=5.0)
        self.assertEqual((found.missed, rig.relays.asked), ((OUT,), []))

    def test_an_extra_coordinate_a_cap_dropped_is_named_in_the_answer_and_the_lag(self) -> None:
        p = Party()
        lists = [p.sign(Draft(SET, (("d", d),), ""), at) for d, at in (("a", 1), ("b", 2))]
        rig = Rig(lists, publishers=[p.key], kinds=[SET], caps=Caps(extra=1))
        rig.settle()
        asked = Filter(kinds=(SET,), authors=(p.key,))
        found = rig.kept.relays.query([asked], [READ], outbox=[], timeout=5.0)
        self.assertEqual([e["id"] for e in found.events], [lists[1]["id"]])
        self.assertEqual(found.coordinates, (coordinate_of(SET, p.key, "a"),))
        self.assertEqual(rig.kept.lag().capped, ((p.key, SET),))


class Restarts(unittest.TestCase):
    def test_a_read_after_a_restart_on_a_file_store_is_answered_from_the_file(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "kept.db"
        p, q, a, b = Party(), Party(), Party(), Party()
        proof_tx = paying(3, b.address)
        proof = q.sign(drafts.patron_proof(proof_tx.transaction.txid))
        events = [p.record(), a.record(), b.record(), proof, a.publication(1)]
        named, patrons = [p.key], [q.key]
        rig = Rig(events, publishers=named, patrons=patrons, store=FileStore(path))
        rig.chain.histories[p.address] = (paying(1, a.address),)
        rig.chain.txs[proof_tx.transaction.txid] = proof_tx
        live = rig.client.read(publishers=named, patrons=patrons, timeout=5.0)
        rig.settle()
        rig.read(publishers=named, patrons=patrons)
        rig.kept.stop()
        again = Rig(events, publishers=named, patrons=patrons, store=FileStore(path))
        self.addCleanup(again.kept.stop)
        again.chain.down = True
        found = again.kept.client.read(publishers=named, patrons=patrons, timeout=5.0)
        self.assertEqual(again.chain.calls, [])
        self.assertEqual(seen(found), seen(live))
        self.assertEqual(found.missed, Missed())
        again.settle()
        self.assertEqual(again.chain.calls, ["genesis"])
        found, asked = again.read(publishers=named, patrons=patrons)
        self.assertEqual(asked, [])
        self.assertEqual(again.chain.calls, ["genesis"])
        self.assertEqual(seen(found), seen(live))
        self.assertEqual(found.missed, Missed())

    def kept_file(self) -> tuple[Path, Rig, Reading]:
        """A file a kept mode kept p's and q's chain reads in, the kept mode
        stopped; a Rig that read with it, and a live read of them."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "kept.db"
        p, q, a, b = Party(), Party(), Party(), Party()
        proof_tx = paying(3, b.address)
        proof = q.sign(drafts.patron_proof(proof_tx.transaction.txid))
        events = [p.record(), a.record(), b.record(), proof, a.publication(1)]
        rig = Rig(events, publishers=[p.key], patrons=[q.key], store=FileStore(path))
        rig.chain.histories[p.address] = (paying(1, a.address),)
        rig.chain.txs[proof_tx.transaction.txid] = proof_tx
        live = rig.client.read(publishers=[p.key], patrons=[q.key], timeout=5.0)
        rig.settle()
        rig.read(publishers=[p.key], patrons=[q.key])
        rig.kept.stop()
        return path, rig, live

    def test_a_start_on_a_file_with_the_chain_server_down_answers_from_the_file(self) -> None:
        path, rig, live = self.kept_file()
        named, patrons = list(rig.kept._publishers), list(rig.kept._patrons)
        again = Rig(rig.relays.events, publishers=named, patrons=patrons, store=FileStore(path))
        self.addCleanup(again.kept.stop)
        again.chain.down = True
        again.loop.auto = True
        again.kept.start(timeout=1.0)
        self.assertEqual(again.chain.calls, ["genesis"])
        found = again.kept.client.read(publishers=named, patrons=patrons, timeout=5.0)
        self.assertEqual(seen(found), seen(live))
        self.assertEqual(found.missed, Missed())

    def test_a_start_on_a_file_whose_chain_server_serves_another_chain_is_refused(self) -> None:
        path, rig, _ = self.kept_file()
        named = list(rig.kept._publishers)
        again = Rig(rig.relays.events, publishers=named, store=FileStore(path))
        again.chain.first = GENESIS["signet"]
        again.loop.auto = True
        with self.assertRaises(RefusedError):
            again.kept.start(timeout=1.0)
        self.assertFalse(again.loop.running)
        self.assertIsNone(again.kept.chain.lag().tip)

    def test_a_server_without_the_chains_own_block_is_refused_until_it_holds_it(self) -> None:
        rig = Rig([], network="signet")
        self.addCleanup(rig.kept.stop)
        rig.chain.first = GENESIS["signet"]
        rig.chain.holds = False
        rig.loop.auto = True
        with self.assertRaisesRegex(RefusedError, "block 1 of signet"):
            rig.kept.start(timeout=1.0)
        self.assertNotIn("tip", rig.chain.calls)
        rig.chain.holds = True
        rig.kept.start(timeout=1.0)
        self.assertIn("tip", rig.chain.calls)

    def test_a_file_kept_for_another_chain_is_not_answered_from(self) -> None:
        path, rig, _ = self.kept_file()
        named = list(rig.kept._publishers)
        with self.assertLogs("loudpi.fuzz.kept_chain", "WARNING"):
            again = Rig(
                rig.relays.events, publishers=named, store=FileStore(path), network="signet"
            )
        self.addCleanup(again.kept.stop)
        again.chain.first = GENESIS["signet"]
        self.assertIsNone(again.kept.chain.lag().tip)
        again.loop.auto = True
        again.kept.start(timeout=1.0)
        self.assertEqual(again.chain.calls[:3], ["genesis", "in_best_chain", "tip"])

    def test_a_kept_mode_on_a_memory_store_keeps_no_chain_across_a_restart(self) -> None:
        p, a = Party(), Party()
        events = [p.record(), a.record()]
        rig = Rig(events, publishers=[p.key])
        rig.chain.histories[p.address] = (paying(1, a.address),)
        rig.settle()
        self.assertIsNone(rig.kept.chain.file)
        self.assertNotIn("header", rig.chain.calls)


class Runs(unittest.TestCase):
    def test_start_returns_once_the_read_relays_are_caught_up_and_stop_stops_the_loop(
        self,
    ) -> None:
        p = Party()
        rig = Rig([p.publication(1)], publishers=[p.key])
        rig.loop.auto = True
        with rig.kept as kept:
            self.assertTrue(rig.loop.running)
            self.assertIn(READ, rig.loop.on)
            self.assertTrue(kept.caught_up())
        self.assertFalse(rig.loop.running)
        with self.assertRaises(RefusedError):
            rig.kept.start(timeout=1.0)

    def test_start_waits_until_the_read_relays_are_caught_up(self) -> None:
        p = Party()
        rig = Rig([p.publication(1)], publishers=[p.key])
        rig.loop.late = 3
        rig.kept.start(timeout=5.0)
        self.assertEqual(rig.loop.late, 0)
        self.assertTrue(rig.kept.caught_up())
        rig.kept.stop()

    def test_reads_and_sends_after_stop_go_live_and_keep_nothing(self) -> None:
        p = Party()
        rig = Rig([p.publication(1)], publishers=[p.key])
        rig.loop.auto = True
        with rig.kept:
            pass
        rig.relays.events.append(p.publication(2))
        found, asked = rig.read(publishers=[p.key])
        self.assertNotEqual(asked, [])
        self.assertEqual(len(found.view.publications), 2)
        rig.kept.client.publish(drafts.publication(file(3)), p.signer, timeout=5.0)
        self.assertEqual(rig.kept._store.events([Filter(kinds=(PUB,), authors=(p.key,))]), ())

    def test_a_start_the_chain_server_fails_can_be_tried_again(self) -> None:
        rig = Rig([])
        with mock.patch.object(rig.chain, "genesis", side_effect=FuzzError("down")):
            with self.assertRaises(FuzzError):
                rig.kept.start(timeout=1.0)
        self.assertFalse(rig.loop.running)
        rig.kept.start(timeout=1.0)
        self.assertTrue(rig.loop.running)
        rig.kept.stop()

    def test_a_start_that_fails_once_the_loop_runs_stops_it(self) -> None:
        p = Party()
        rig = Rig([], publishers=[p.key])
        with mock.patch.object(rig.kept, "_update", side_effect=RuntimeError("broken")):
            with self.assertRaises(RuntimeError):
                rig.kept.start(timeout=1.0)
        self.assertFalse(rig.loop.running)

    def test_start_and_stop_refuse_a_thread_with_a_running_loop(self) -> None:
        rig = Rig([])

        async def main() -> None:
            with self.assertRaisesRegex(RefusedError, "asyncio.to_thread"):
                rig.kept.start(timeout=1.0)
            with self.assertRaisesRegex(RefusedError, "asyncio.to_thread"):
                rig.kept.stop()

        asyncio.run(main())
        self.assertFalse(rig.loop.running)


class Lags(unittest.TestCase):
    def test_followed_on_names_the_items_followed_on_a_relay_marked_or_not(self) -> None:
        p, c = Party(), Party()
        rig = Rig([], publishers=[p.key])
        rig.settle()
        before = rig.kept.followed_on(READ)
        self.assertTrue(before)
        self.assertEqual(rig.kept.followed_on("wss://not.followed.example"), frozenset())
        rig.kept.follow(filters=[Filter(kinds=(MUTES,), authors=(c.key,))])
        rig.kept._update()
        self.assertEqual(len(rig.kept.followed_on(READ) - before), 1)

    def test_lag_names_each_relay_followed_the_chain_and_the_keys_a_cap_dropped(self) -> None:
        p, q = Party(), Party()
        lists = p.sign(Draft(RELAY_LIST, (("r", OUT),), ""))
        events = [lists, p.record(), p.publication(1, at=1), p.publication(2, at=2)]
        rig = Rig(events, publishers=[p.key, q.key], caps=Caps(publications=1))
        rig.settle()
        found = rig.kept.lag()
        self.assertEqual(
            found,
            Lag(
                (
                    RelayLag(READ, True, True, True, 0.0, False, 0, ()),
                    RelayLag(OUT, True, False, True, 0.0, False, 0, ()),
                ),
                ChainLag(TIP, 0.0, ()),
                ((p.key, PUB),),
                False,
                0.0,
                0,
            ),
        )
        rig.loop.up.clear()
        rig.loop.last[READ] = time.time() - 60.0
        found = rig.kept.lag()
        self.assertAlmostEqual(found.relays[0].behind, 60.0, delta=5.0)
        self.assertEqual(found.read_relays_behind, found.relays[0].behind)
        self.assertEqual((found.relays[1].behind, found.outbox_not_caught_up), (math.inf, 1))
        rig.loop.left[READ] = frozenset(("over",))
        rig.loop.negentropy.add(READ)
        rig.loop.unsure[READ] = (("item", 5),)
        found = rig.kept.lag()
        self.assertEqual(found.relays[0].negentropy, True)
        self.assertEqual(found.relays[0].unfollowed, 1)
        self.assertEqual(found.relays[0].unsure, (("item", 5),))
        self.assertEqual(found.relays[1].negentropy, False)
        self.assertEqual((found.relays[0].error, found.relays[0].error_at), (None, None))
        rig.loop.errors[READ] = ("NOTICE: slow down", 1000.0)
        found = rig.kept.lag()
        self.assertEqual(
            (found.relays[0].error, found.relays[0].error_at), ("NOTICE: slow down", 1000.0)
        )
        rig.kept.unfollow(publishers=[p.key])
        rig.settle()
        self.assertEqual(rig.kept.lag().capped, ())

    def test_a_read_of_a_followed_filter_reports_what_its_total_cap_took(self) -> None:
        p, q = Party(), Party()
        notes = Filter(kinds=(1,), authors=(q.key,))
        first, second = (q.sign(Draft(1, (), text)) for text in ("a", "b"))
        rig = Rig([first], publishers=[p.key], filters=[notes], caps=Caps(followed=1))
        rig.settle()
        rig.relays.events.append(second)
        rig.settle()
        found = rig.kept.relays.query([notes], [READ], outbox=[], timeout=5.0)
        self.assertIn(q.key, found.keys)
        self.assertIn((q.key, 1), rig.kept.lag().capped)

    def test_derived_keys_go_first_then_the_store_is_full_of_the_program_s_own(self) -> None:
        p, a = Party(), Party()
        events = [p.record(), p.publication(1, at=1), a.record()]
        rig = Rig(events, publishers=[p.key], caps=Caps(events=3))
        rig.chain.histories[p.address] = (paying(1, a.address),)
        rig.settle()
        everything = [Filter(kinds=())]
        self.assertEqual(
            {e["id"] for e in rig.kept._store.events(everything)}, {e["id"] for e in events}
        )
        rig.relays.events.append(p.publication(2, at=2))
        rig.settle()
        kept = {e["id"] for e in rig.kept._store.events(everything)}
        self.assertNotIn(a.record()["id"], kept)
        self.assertEqual(len(kept), 3)
        self.assertFalse(rig.kept.lag().full)
        rig.relays.events.append(p.publication(3, at=3))
        rig.settle()
        found = rig.kept.lag()
        self.assertTrue(found.full)
        self.assertIn((p.key, PUB), found.capped)
        reading, _ = rig.read(publishers=[p.key])
        self.assertIn(p.key, reading.missed.keys)
        rig.kept.unfollow(publishers=[p.key])
        rig.settle()
        self.assertFalse(rig.kept.lag().full)

    def test_an_add_that_finds_the_store_full_during_a_follow_stays_noted(self) -> None:
        class FullOnFollow(MemoryStore):
            recorded: mode._Recorded | None = None

            def add(self, events: Sequence[Mapping[str, object]]) -> Added:
                return Added(full=True)

            def follow(self, follows: Followed) -> None:
                super().follow(follows)
                if self.recorded is not None:
                    self.recorded.add([])

        store = FullOnFollow()
        recorded = mode._Recorded(store)
        recorded.follow(Followed(keys=frozenset({Party().key})))
        store.recorded = recorded
        recorded.follow(Followed())
        self.assertTrue(recorded.full)

    def test_a_relay_followed_with_no_status_yet_is_behind_without_bound(self) -> None:
        p = Party()
        rig = Rig([], publishers=[p.key])
        rig.kept._update()
        rig.loop.on.clear()
        found = rig.kept.lag()
        self.assertEqual(
            found.relays, (RelayLag(READ, False, True, False, math.inf, False, 0, ()),)
        )
        self.assertEqual(found.read_relays_behind, math.inf)

    def test_once_stopped_lag_names_nothing(self) -> None:
        p = Party()
        rig = Rig([p.publication(1)], publishers=[p.key])
        rig.loop.auto = True
        with rig.kept:
            pass
        self.assertEqual(rig.kept.lag(), Lag((), ChainLag(None, 0.0, ()), (), False, 0.0, 0))


if __name__ == "__main__":
    unittest.main()
