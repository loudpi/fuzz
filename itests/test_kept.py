"""The kept loop on relays against nak relays the sandbox runs on
127.0.0.1: live events after EOSE, a drop and its catch-up with and without
NIP-77, a backdated event, a key followed later, a set of 500 items, a
follow change across REQs, a relay followed again at once, the REQ budget,
an empty relay that sends no EOSE for a REQ of limit 0 alone, and the
errors of a relay that sends NOTICE, closes each REQ or never answers, the
NOTICE a relay without NIP-77 answers the negentropy try with, no error, the
host guard, fuzz.Client beside it on the main thread, kept.chain on
bitcoind through a payment, its block and a reorg, a read of kept.client
asking it nothing, and fuzz.Kept whole: kept.client reads as client reads
through a publish, a payment, a block and a relay drop, the lag report
through the drop, and a withdrawal and a deletion that the relay applies
and the store does not; kinds and filters a program names beside the
Fuzz kinds, kept and answered from the store; and a kept mode started
again on its FileStore with Esplora unreachable, answering the tip, the
history, its block times and headers from the file."""

import hashlib
import json
import socket
import tempfile
import threading
import time
import unittest
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import fields
from functools import partial
from pathlib import Path
from unittest import mock

from nostr_sdk import EventBuilder, Keys, Kind, Tag, Timestamp

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import drafts, testing
from loudpi.fuzz.adapters import kept as adapter
from loudpi.fuzz.adapters.esplora import Esplora
from loudpi.fuzz.adapters.kept import Loop, Status
from loudpi.fuzz.adapters.relays import NostrRelays
from loudpi.fuzz.client import Client, Missed, Reading
from loudpi.fuzz.drafts import Draft
from loudpi.fuzz.events.nip01 import JsonObject
from loudpi.fuzz.file import FileStore
from loudpi.fuzz.kept import Kept
from loudpi.fuzz.memory import MemoryStore
from loudpi.fuzz.model.events import record_message
from loudpi.fuzz.model.terms import is_publication, is_publisher, is_withdrawn
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    BlockHash,
    Coordinate,
    FileHash,
    FuzzError,
    Key,
    Sats,
    Seconds,
    Txid,
)
from loudpi.fuzz.ports import ChainSource, ChainTx, Filter, Head, History, Signer, Store
from loudpi.fuzz.testing._sandbox import free_port

from .processes import Answer, raw, silent

PUB = fuzz.PUBLICATION_KIND
SANDBOX: list[testing.Sandbox] = []


def setUpModule() -> None:
    stack = ExitStack()
    SANDBOX.append(stack.enter_context(testing.sandbox()))
    unittest.addModuleCleanup(stack.close)


def file(n: int, salt: str = "") -> str:
    return hashlib.sha256(f"{salt}{n}".encode()).hexdigest()


def publication(keys: Keys, d: str, at: int | None = None) -> dict[str, object]:
    """A publication of d by keys, dated at, or now."""
    builder = EventBuilder(Kind(PUB), "").tags([Tag.parse(["d", d])])
    if at is not None:
        builder = builder.custom_created_at(Timestamp.from_secs(at))
    found: dict[str, object] = json.loads(builder.finalize(keys).as_json())
    return found


def key(keys: Keys) -> Key:
    return Key(keys.public_key().to_hex())


def publications(keys: Keys) -> Filter:
    return Filter(kinds=(PUB, 5), authors=(key(keys),))


def held(store: Store, *events: Mapping[str, object]) -> bool:
    ids = {str(e["id"]) for e in events}
    found = store.events([Filter(kinds=(), ids=tuple(ids))])
    return {str(e["id"]) for e in found} == ids


def until(check: Callable[[], bool], seconds: float = 30.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.1)
    return check()


def status(loop: Loop, url: str) -> Status:
    return next(found for found in loop.status() if found.relay == url)


def caught_up(loop: Loop, url: str) -> Callable[[], bool]:
    return lambda: status(loop, url).caught_up


@contextmanager
def running(*, loopback: bool = True) -> Iterator[tuple[Loop, Store]]:
    store = MemoryStore()
    loop = Loop(store, "regtest", loopback=loopback)
    loop.start()
    try:
        yield loop, store
    finally:
        loop.stop()


def send(url: str, event: Mapping[str, object]) -> None:
    outcomes = NostrRelays(loopback=True).send(event, [url], timeout=10.0)
    assert [o.status for o in outcomes] == ["accepted"], outcomes


class Live(unittest.TestCase):
    def test_an_event_sent_after_eose_arrives_live(self) -> None:
        relay = SANDBOX[0].restartable()
        keys = Keys.generate()
        with running() as (loop, store):
            loop.follow(relay.url, [publications(keys)])
            self.assertTrue(until(caught_up(loop, relay.url)))
            new = publication(keys, file(1))
            send(relay.url, new)
            self.assertTrue(until(lambda: held(store, new), 10.0))


class Drop(unittest.TestCase):
    def drop(self, negentropy: bool) -> tuple[Status, Store, dict[str, object], dict[str, object]]:
        keys = Keys.generate()
        first = publication(keys, file(1))
        relay = SANDBOX[0].restartable([first], negentropy=negentropy)
        with running() as (loop, store):
            loop.follow(relay.url, [publications(keys)])
            self.assertTrue(until(caught_up(loop, relay.url)))
            self.assertTrue(held(store, first))
            self.assertEqual(status(loop, relay.url).unsure, ())
            relay.stop()
            self.assertTrue(until(lambda: not status(loop, relay.url).connected, 10.0))
            after = publication(keys, file(2))
            # Dated an hour back: older than the mark less 10 minutes.
            backdated = publication(keys, file(3), int(time.time()) - 3600)
            relay.start([first, after, backdated])
            self.assertTrue(until(caught_up(loop, relay.url), 60.0))
            self.assertTrue(held(store, after))
            return status(loop, relay.url), store, after, backdated

    def test_a_drop_is_caught_up_with_negentropy_backdated_events_among_them(self) -> None:
        found, store, _, backdated = self.drop(negentropy=True)
        self.assertTrue(found.negentropy)
        self.assertTrue(held(store, backdated))

    def test_a_drop_is_caught_up_since_the_mark_without_negentropy(self) -> None:
        found, store, _, backdated = self.drop(negentropy=False)
        self.assertFalse(found.negentropy)
        # The limit the design writes: older than the mark less 10 minutes.
        self.assertFalse(held(store, backdated))


class Later(unittest.TestCase):
    def test_a_key_followed_later_on_a_relay_without_nip77_gets_all_its_old_events(self) -> None:
        first, later = Keys.generate(), Keys.generate()
        now = int(time.time())
        # More than nak gives for one REQ, three to a second.
        old = [publication(later, file(n), now - 5000 + n // 3) for n in range(1200)]
        relay = SANDBOX[0].restartable(old)
        with running() as (loop, store):
            loop.follow(relay.url, [publications(first)])
            self.assertTrue(until(caught_up(loop, relay.url)))
            loop.follow(relay.url, [publications(first), publications(later)])
            self.assertTrue(until(lambda: held(store, *old), 60.0))
            self.assertTrue(until(caught_up(loop, relay.url)))
            self.assertEqual(status(loop, relay.url).unsure, ())


class Sets(unittest.TestCase):
    def test_a_set_of_500_items_is_followed_and_kept_current(self) -> None:
        keys = Keys.generate()
        now = int(time.time())
        ds = [file(n) for n in range(500)]
        items = [publication(keys, d, now - 1000) for d in ds]
        relay = SANDBOX[0].restartable(items, negentropy=True)
        followed = Filter(kinds=(PUB,), authors=(key(keys),), tags=(("d", tuple(ds)),))
        with running() as (loop, store):
            loop.follow(relay.url, [followed])
            self.assertTrue(until(lambda: held(store, *items), 60.0))
            self.assertTrue(until(caught_up(loop, relay.url)))
            self.assertEqual(status(loop, relay.url).unfollowed, 0)
            newer = publication(keys, ds[7])
            send(relay.url, newer)
            self.assertTrue(until(lambda: held(store, newer), 10.0))
            self.assertFalse(held(store, items[7]))


class Change(unittest.TestCase):
    def test_items_a_follow_change_moves_to_another_req_stay_live(self) -> None:
        keys = Keys.generate()
        relay = SANDBOX[0].restartable()
        # One item per kind, none merged: 10 to a REQ. The coordinate is
        # the 20th, in the second REQ, and in the third after the change.
        kinds = [Filter(kinds=(n,), authors=(key(keys),)) for n in range(30000, 30019)]
        kinds += [Filter(kinds=(PUB, 5), authors=(key(keys),), tags=(("d", (file(0),)),))]
        with running() as (loop, store):
            loop.follow(relay.url, kinds)
            self.assertTrue(until(caught_up(loop, relay.url)))
            front = Filter(kinds=(30100,), authors=(key(keys),))
            loop.follow(relay.url, [front, *kinds])
            self.assertTrue(until(caught_up(loop, relay.url)))
            moved = publication(keys, file(0))
            send(relay.url, moved)
            self.assertTrue(until(lambda: held(store, moved), 10.0))

    def test_a_relay_followed_again_at_once_after_none_is_caught_up_and_live(self) -> None:
        keys = Keys.generate()
        relay = SANDBOX[0].restartable()
        with running() as (loop, store):
            loop.follow(relay.url, [publications(keys)])
            self.assertTrue(until(caught_up(loop, relay.url)))
            again = time.time()
            loop.follow(relay.url, [])
            loop.follow(relay.url, [publications(keys)])

            def caught_up_again() -> bool:
                found = status(loop, relay.url)
                return found.caught_up and (found.last or 0) > again

            self.assertTrue(until(caught_up_again))
            new = publication(keys, file(1))
            send(relay.url, new)
            self.assertTrue(until(lambda: held(store, new), 10.0))

    def test_items_over_the_req_budget_are_counted_unfollowed(self) -> None:
        keys = Keys.generate()
        relay = SANDBOX[0].restartable()
        # 8 REQs of 10 filters, one item to a filter: 81 leaves one out.
        items = [Filter(kinds=(n,), authors=(key(keys),)) for n in range(30000, 30081)]
        with running() as (loop, _):
            loop.follow(relay.url, items)
            self.assertTrue(until(caught_up(loop, relay.url)))
            self.assertEqual(status(loop, relay.url).unfollowed, 1)


def rs_relay(asked: list[object]) -> list[list[object]]:
    """An empty relay that answers as nostr-rs-relay 0.10.0 does: no EOSE for
    a REQ whose filters all have limit 0, EOSE for any other REQ; and
    NEG-ERR for NIP-77."""
    if asked[0] == "REQ":
        filters = asked[2:]
        if all(isinstance(f, dict) and f.get("limit") == 0 for f in filters):
            return []
        return [["EOSE", asked[1]]]
    if asked[0] == "NEG-OPEN":
        return [["NEG-ERR", asked[1], "error: no negentropy here"]]
    return []


def noting(asked: list[object]) -> list[list[object]]:
    """An empty relay that sends a NOTICE before each EOSE."""
    if asked[0] == "REQ":
        return [["NOTICE", "slow down"], ["EOSE", asked[1]]]
    if asked[0] == "NEG-OPEN":
        return [["NEG-ERR", asked[1], "error: no negentropy here"]]
    return []


# What relays without NIP-77 answer a NEG-OPEN with, in a NOTICE.
REFUSALS = {
    "nostr-rs-relay 0.10.0": "could not parse command",
    "strfry 1.1.3": "ERROR: bad msg: negentropy disabled",
    "nak 0.23.0": "failed to parse envelope: unknown envelope label",
}


def refusing(texts: Sequence[str], heard: list[object]) -> Answer:
    """An empty relay without NIP-77, which answers a NEG message with texts,
    a NOTICE each; the type of each message it gets goes to heard."""

    def answer(asked: list[object]) -> list[list[object]]:
        heard.append(asked[0])
        if asked[0] == "REQ":
            return [["EOSE", asked[1]]]
        return [["NOTICE", text] for text in texts] if str(asked[0]).startswith("NEG-") else []

    return answer


def closing(asked: list[object]) -> list[list[object]]:
    """A relay that closes every REQ."""
    return [["CLOSED", asked[1], "blocked: not here"]] if asked[0] == "REQ" else []


class Empty(unittest.TestCase):
    def test_a_relay_that_holds_nothing_is_caught_up_with_and_without_nip77(self) -> None:
        for negentropy in (True, False):
            with self.subTest(negentropy=negentropy):
                relay = SANDBOX[0].restartable(negentropy=negentropy)
                with running() as (loop, _):
                    loop.follow(relay.url, [publications(Keys.generate())])
                    self.assertTrue(until(caught_up(loop, relay.url)))
                    found = status(loop, relay.url)
                    self.assertEqual((found.negentropy, found.error), (negentropy, None))
                    self.assertIsNotNone(found.last)

    def test_a_relay_that_sends_no_eose_for_limit_0_alone_is_caught_up(self) -> None:
        with raw(rs_relay) as url, running() as (loop, _):
            loop.follow(url, [publications(Keys.generate())])
            self.assertTrue(until(caught_up(loop, url)))
            self.assertIsNone(status(loop, url).error)

    def test_a_notice_is_the_relay_s_error_with_its_time(self) -> None:
        with raw(noting) as url, running() as (loop, _):
            before = time.time()
            loop.follow(url, [publications(Keys.generate())])
            self.assertTrue(until(caught_up(loop, url)))
            found = status(loop, url)
            self.assertEqual(found.error, "NOTICE: slow down")
            self.assertTrue(before <= (found.error_at or 0.0) <= time.time())

    def refused(self, texts: Sequence[str], nips: list[int] | None) -> tuple[str | None, int]:
        """The error of a relay that answers negentropy with texts, once it
        is caught up, and how often it was asked for negentropy; nips: those
        its NIP-11 lists, None for no NIP-11."""
        heard: list[object] = []
        document: JsonObject | None = None if nips is None else {"supported_nips": nips}
        with raw(refusing(texts, heard), document) as url, running() as (loop, _):
            loop.follow(url, [publications(Keys.generate())])
            self.assertTrue(until(caught_up(loop, url)))
            self.assertFalse(status(loop, url).negentropy)
            return status(loop, url).error, heard.count("NEG-OPEN")

    def test_a_relay_that_refuses_negentropy_with_a_notice_has_no_error(self) -> None:
        for relay, text in REFUSALS.items():
            with self.subTest(relay):
                self.assertEqual(self.refused([text], None), (None, 1))
                self.assertEqual(self.refused([text], [1, 11, 77]), (None, 1))

    def test_a_relay_whose_nip11_lists_no_nip77_is_not_asked_for_negentropy(self) -> None:
        self.assertEqual(self.refused(["could not parse command"], [1, 11]), (None, 0))

    def test_a_notice_about_something_else_during_the_try_is_the_error(self) -> None:
        for relay, text in REFUSALS.items():
            with self.subTest(relay):
                found = self.refused(["slow down", text], None)
                self.assertEqual(found, ("NOTICE: slow down", 1))

    def test_a_relay_that_closes_each_req_is_not_caught_up_and_says_why(self) -> None:
        with raw(closing) as url, running() as (loop, _):
            before = time.time()
            loop.follow(url, [publications(Keys.generate())])
            self.assertTrue(until(lambda: status(loop, url).error is not None, 10.0))
            found = status(loop, url)
            self.assertFalse(found.caught_up)
            self.assertIn("blocked: not here", found.error or "")
            self.assertTrue(before <= (found.error_at or 0.0) <= time.time())

    def test_a_relay_that_never_answers_says_it_had_no_eose_in_time(self) -> None:
        with mock.patch.object(adapter, "WAIT", 1.0), silent() as url, running() as (loop, _):
            loop.follow(url, [publications(Keys.generate())])
            self.assertTrue(until(lambda: status(loop, url).error is not None, 10.0))
            found = status(loop, url)
            self.assertFalse(found.caught_up)
            self.assertIn("no EOSE in 1.0 s", found.error or "")
            self.assertIsNotNone(found.error_at)


class Guard(unittest.TestCase):
    def test_a_relay_the_guard_refuses_is_never_connected(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(4.0)
            url = f"ws://127.0.0.1:{server.getsockname()[1]}"
            with running(loopback=False) as (loop, _):
                loop.follow(url, [publications(Keys.generate())])
                with self.assertRaises(TimeoutError):
                    server.accept()
                found = status(loop, url)
                self.assertFalse(found.connected)
                self.assertIn("host guard", found.error or "")


class Beside(unittest.TestCase):
    def test_fuzz_client_reads_and_sends_on_the_main_thread_while_it_runs(self) -> None:
        sandbox = SANDBOX[0]
        client = sandbox.client()
        keys = Keys.generate()
        with running() as (loop, store):
            loop.follow(sandbox.relay_url, [publications(keys)])
            self.assertTrue(until(caught_up(loop, sandbox.relay_url)))
            for n in range(5):
                d = file(n, "beside")
                sent = publication(keys, d)
                outcomes = client.send(sent, timeout=10.0)
                self.assertEqual([o.status for o in outcomes], ["accepted"])
                reading = client.read(publishers=[key(keys)], timeout=10.0)
                at = Coordinate(f"{PUB}:{key(keys)}:{d}")
                self.assertTrue(is_publication(reading.view, at))
                self.assertTrue(until(partial(held, store, sent), 10.0))


def seen(reading: Reading) -> dict[str, object]:
    """The View's fields, each tuple as a set."""
    view = reading.view
    found = {f.name: getattr(view, f.name) for f in fields(view)}
    return {name: frozenset(v) if isinstance(v, tuple) else v for name, v in found.items()}


class Asked:
    """A chain server that notes the name of each call made on the main
    thread."""

    def __init__(self, server: ChainSource) -> None:
        self.server = server
        self.names: list[str] = []

    def note(self, name: str) -> None:
        if threading.current_thread() is threading.main_thread():
            self.names.append(name)

    def genesis(self, timeout: float) -> BlockHash:
        self.note("genesis")
        return self.server.genesis(timeout)

    def tip(self, timeout: float) -> BlockHash:
        self.note("tip")
        return self.server.tip(timeout)

    def in_best_chain(self, block: BlockHash, timeout: float) -> bool:
        self.note("in_best_chain")
        return self.server.in_best_chain(block, timeout)

    def history(self, address: BitcoinAddress, tip: BlockHash, timeout: float) -> History:
        self.note("history")
        return self.server.history(address, tip, timeout)

    def head(self, address: BitcoinAddress, kept: History | None, timeout: float) -> Head:
        self.note("head")
        return self.server.head(address, kept, timeout)

    def transaction(self, txid: Txid, timeout: float) -> ChainTx | None:
        self.note("transaction")
        return self.server.transaction(txid, timeout)

    def header(self, block: BlockHash, timeout: float) -> bytes:
        self.note("header")
        return self.server.header(block, timeout)

    def broadcast(self, raw: bytes, timeout: float, *, live: bool = False) -> Txid:
        self.note("broadcast")
        return self.server.broadcast(raw, timeout, live=live)


class Chain(unittest.TestCase):
    def test_a_payment_its_block_and_a_reorg_read_as_a_live_read_reads_them(self) -> None:
        sandbox = SANDBOX[0]
        client = sandbox.client()
        signer, wallet, payer = sandbox.signer(), sandbox.wallet(), sandbox.wallet()
        signature = wallet.sign_message(record_message(signer.key))
        record = drafts.address_record(wallet.address_text, signature, "regtest")
        outcomes = client.publish(record, signer, timeout=10.0).outcomes
        self.assertEqual([o.status for o in outcomes], ["accepted"])
        with Kept(client, publishers=[signer.key], chain_every=0.2) as kept:
            asked = Asked(kept.chain.server)
            kept.chain.server = asked

            def placed(txid: Txid, block: BlockHash | None) -> Callable[[], bool]:
                def check() -> bool:
                    found = kept.chain.kept_history(wallet.bitcoin_address)
                    txs = () if found is None else found.transactions
                    return any(t.transaction.txid == txid and t.block == block for t in txs)

                return check

            def same() -> None:
                live = client.read(publishers=[signer.key], timeout=10.0)
                asked.names.clear()
                found = kept.client.read(publishers=[signer.key], timeout=10.0)
                self.assertEqual(seen(found), seen(live))
                self.assertEqual(found.missed, Missed())
                self.assertEqual(asked.names, [])

            txid = sandbox.pay(payer, [(wallet.address_text, Sats(10_000))], signer.key)
            self.assertTrue(until(placed(txid, None)))
            same()
            block = sandbox.mine()
            self.assertTrue(until(placed(txid, block)))
            self.assertTrue(kept.chain.in_best_chain(block, 10.0))
            same()
            sandbox.reorg(1)
            self.assertTrue(until(placed(txid, None)))
            self.assertFalse(kept.chain.in_best_chain(block, 10.0))
            same()
            again = sandbox.mine()
            self.assertTrue(until(placed(txid, again)))
            same()


def placed(kept: Kept, address: BitcoinAddress, txid: Txid, block: BlockHash | None) -> bool:
    """kept.chain holds txid in address's history, in block."""
    found = kept.chain.kept_history(address)
    txs = () if found is None else found.transactions
    return any(t.transaction.txid == txid and t.block == block for t in txs)


class Whole(unittest.TestCase):
    def test_a_kept_read_is_a_live_read_until_the_relay_applies_a_deletion(self) -> None:
        sandbox = SANDBOX[0]
        relay = sandbox.restartable()
        client = Client(
            chain="regtest",
            chain_server=sandbox.client().chain_server,
            read_relays=[relay.url],
            write_relays=[relay.url],
            loopback=True,
        )
        signer, patron = sandbox.signer(), sandbox.signer()
        wallet, payer = sandbox.wallet(), sandbox.wallet()
        sent: list[dict[str, object]] = []

        def signed(draft: Draft, by: Signer) -> dict[str, object]:
            found = by.sign(draft.unsigned(by.key, Seconds(int(time.time()))))
            sent.append(found)
            return found

        def post(draft: Draft, by: Signer = signer) -> dict[str, object]:
            found = signed(draft, by)
            outcomes = client.send(found, timeout=10.0)
            self.assertEqual([o.status for o in outcomes], ["accepted"])
            return found

        def read(of: Client) -> Reading:
            return of.read(publishers=[signer.key], patrons=[patron.key], timeout=10.0)

        def same(kept: Kept) -> Reading:
            last: list[tuple[Reading, Reading, float]] = []

            def matched() -> bool:
                live, found = read(client), read(kept.client)
                last[:] = [(live, found, kept.lag().read_relays_behind)]
                return (
                    live.missed == found.missed == Missed()
                    and last[0][2] == 0.0
                    and seen(found) == seen(live)
                )

            until(matched)
            live, found, behind = last[0]
            self.assertEqual(seen(found), seen(live))
            self.assertEqual(live.missed, Missed())
            self.assertEqual(found.missed, Missed())
            self.assertEqual(behind, 0.0)
            return found

        signature = wallet.sign_message(record_message(signer.key))
        post(drafts.address_record(wallet.address_text, signature, "regtest"))
        one, two = FileHash(file(1, "whole")), FileHash(file(2, "whole"))
        first = post(drafts.publication(one))
        named, patrons = [signer.key], [patron.key]
        with Kept(client, publishers=named, patrons=patrons, chain_every=0.2) as kept:
            same(kept)
            second = post(drafts.publication(two))
            self.assertEqual(len(same(kept).view.publications), 2)
            txid = sandbox.pay(payer, [(wallet.address_text, Sats(10_000))], patron.key)
            self.assertTrue(until(partial(placed, kept, wallet.bitcoin_address, txid, None)))
            same(kept)
            block = sandbox.mine()
            self.assertTrue(until(partial(placed, kept, wallet.bitcoin_address, txid, block)))
            same(kept)

            relay.stop()
            self.assertTrue(until(lambda: not kept.lag().relays[0].connected))
            lag = kept.lag()
            self.assertEqual([found.relay for found in lag.relays], [relay.url])
            self.assertFalse(lag.relays[0].caught_up)
            self.assertIn(lag.relays[0].error, ("disconnected", "not reached"))
            self.assertIsNotNone(lag.relays[0].error_at)
            self.assertGreater(lag.read_relays_behind, 0.0)
            self.assertEqual(read(kept.client).missed.relays, (relay.url,))
            proof = signed(drafts.patron_proof(txid), patron)
            relay.start(sent)
            self.assertTrue(until(partial(held, kept._store, proof)))
            same(kept)

            at_one = Coordinate(f"{PUB}:{signer.key}:{one}")
            at_two = Coordinate(f"{PUB}:{signer.key}:{two}")
            withdrawal = post(Draft(5, (("a", at_one), ("k", str(PUB))), ""))
            deletion = post(Draft(5, (("e", str(second["id"])),), ""))
            self.assertTrue(until(partial(held, kept._store, withdrawal, deletion)))
            live, found = read(client), read(kept.client)
            self.assertEqual(found.missed, Missed())
            self.assertEqual(set(found.view.withdrawals), set(live.view.withdrawals))
            self.assertTrue(is_publication(found.view, at_one))
            self.assertTrue(is_publication(found.view, at_two))
            self.assertTrue(is_withdrawn(found.view, at_one))
            self.assertFalse(is_withdrawn(found.view, at_two))
            self.assertTrue(is_publisher(found.view, signer.key))
            self.assertFalse(is_publication(live.view, at_one))
            self.assertFalse(is_publication(live.view, at_two))
            self.assertFalse(is_publisher(live.view, signer.key))
            self.assertTrue(held(kept._store, first, second))

        with Kept(client, publishers=named, patrons=patrons, chain_every=0.2) as later:
            found = same(later)
            self.assertFalse(is_publication(found.view, at_one))
            self.assertFalse(is_publisher(found.view, signer.key))


class Restart(unittest.TestCase):
    def test_a_kept_mode_started_again_on_its_file_answers_from_it_with_esplora_unreachable(
        self,
    ) -> None:
        sandbox = SANDBOX[0]
        client = sandbox.client()
        signer, wallet, payer = sandbox.signer(), sandbox.wallet(), sandbox.wallet()
        signature = wallet.sign_message(record_message(signer.key))
        record = drafts.address_record(wallet.address_text, signature, "regtest")
        outcomes = client.publish(record, signer, timeout=10.0).outcomes
        self.assertEqual([o.status for o in outcomes], ["accepted"])
        txid = sandbox.pay(payer, [(wallet.address_text, Sats(10_000))], signer.key)
        block = sandbox.mine()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "kept.db"
        address, named = wallet.bitcoin_address, [signer.key]
        with Kept(client, publishers=named, store=FileStore(path), chain_every=0.2) as kept:
            self.assertTrue(until(partial(placed, kept, address, txid, block)))
            self.assertTrue(until(lambda: kept.chain.kept_header(block) is not None))
            live = client.read(publishers=named, timeout=10.0)
            tip = kept.chain.tip(10.0)
        paid = client.chain_server.transaction(txid, 10.0)
        assert paid is not None and paid.time is not None
        header = client.chain_server.header(block, 10.0)
        self.assertEqual(int.from_bytes(header[68:72], "little"), paid.time)

        unreachable = Esplora(f"http://127.0.0.1:{free_port()}")
        with self.assertRaises(FuzzError):
            unreachable.tip(1.0)
        down = Client(
            chain="regtest",
            chain_server=unreachable,
            read_relays=client.read_relays,
            write_relays=client.write_relays,
            loopback=True,
        )
        with Kept(down, publishers=named, store=FileStore(path), chain_every=0.2) as again:
            self.assertGreater(again.lag().chain.behind, 0.0)
            self.assertEqual(again.chain.tip(1.0), tip)
            history = again.chain.history(address, tip, 1.0)
            found = [t for t in history.transactions if t.transaction.txid == txid]
            self.assertEqual(
                [(t.block, t.height, t.time) for t in found], [(block, paid.height, paid.time)]
            )
            self.assertTrue(again.chain.in_best_chain(block, 1.0))
            self.assertEqual(again.chain.header(block, 1.0), header)
            reading = again.client.read(publishers=named, timeout=10.0)
            self.assertEqual(reading.missed, Missed())
            self.assertEqual(seen(reading), seen(live))


class Extra(unittest.TestCase):
    def test_kinds_and_filters_named_are_kept_and_answered_as_a_live_read(self) -> None:
        sandbox = SANDBOX[0]
        client = sandbox.client()
        signer, curator = sandbox.signer(), sandbox.signer()

        def post(draft: Draft, by: Signer) -> dict[str, object]:
            found = by.sign(draft.unsigned(by.key, Seconds(int(time.time()))))
            outcomes = client.send(found, timeout=10.0)
            self.assertEqual([o.status for o in outcomes], ["accepted"])
            return found

        profile = post(Draft(0, (), '{"name":"kept"}'), signer)
        curation = Filter(kinds=(30003, 10000), authors=(curator.key,))
        named = Kept(client, publishers=[signer.key], kinds=[0], filters=[curation])
        with named as kept:
            self.assertTrue(until(partial(held, kept._store, profile)))
            picks = post(Draft(30003, (("d", "picks"), ("p", signer.key)), ""), curator)
            mutes = post(Draft(10000, (("p", signer.key),), ""), curator)
            self.assertTrue(until(partial(held, kept._store, picks, mutes)))
            asked = [Filter(kinds=(0,), authors=(signer.key,)), curation]
            relays = client.read_relays
            live = client.relays.query(asked, relays, outbox=[], timeout=10.0)
            with mock.patch.object(client.relays, "query", side_effect=AssertionError("live")):
                found = kept.relays.query(asked, relays, outbox=[], timeout=10.0)
            ids = {str(e["id"]) for e in (profile, picks, mutes)}
            self.assertEqual({str(e["id"]) for e in live.events}, ids)
            self.assertEqual({str(e["id"]) for e in found.events}, ids)
            self.assertEqual(found.missed, ())


if __name__ == "__main__":
    unittest.main()
