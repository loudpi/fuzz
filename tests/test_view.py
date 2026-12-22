"""A View reads one chain, and its address records are of that chain's network.

The signed events are the pinned test vectors' own: a publication by the key P, and
two address records of P naming one witness program, as a tb1 string
(address-record-other-network) and as a bc1 string
(address-record-case-same-key).
"""

import unittest
from collections.abc import Callable, Mapping

from loudpi.fuzz import _fuzz, test_vectors
from loudpi.fuzz.model import terms
from loudpi.fuzz.model.chain import Block, Output, Transaction
from loudpi.fuzz.model.client import ModelClient
from loudpi.fuzz.model.events import AddressRecord, event, held_events
from loudpi.fuzz.model.values import (
    BitcoinNetwork,
    BlockHash,
    Key,
    RefusedError,
    Txid,
    WrongTipError,
    bitcoin_address,
    block_hash,
    key,
    sats,
    txid,
)
from loudpi.fuzz.model.view import View, best_chain, view

from .test_test_vectors import VECTORS

P = key("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
PUBLICATION = "6e4ff3b456bb0438e16c2735306fe7275bb50a2b1d40826c9ef5524308aac5aa"
TB1_RECORD = "f1bc9ad6aa5ef412b461cb80437a77907ff16188eb74e8cd53d10ea7e2d82dd2"
BC1_RECORD = "eaea44b985302dd621a3e69fe78e4a8f368d15b1855c981646f3ca278126d133"
# The script both records name.
A = bitcoin_address("bc1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qk730p9", "main")


def pinned() -> dict[str, Mapping[str, object]]:
    """Every event of the test vectors' situations by id."""
    return {
        str(raw["id"]): raw
        for vector in test_vectors.load(VECTORS).vectors
        if vector.situation is not None
        for raw in vector.situation.events
    }


EVENTS = pinned()


def seen(chain: BitcoinNetwork, *ids: str) -> View:
    """The View of the events named, read on chain."""
    return view(chain, held_events([EVENTS[i] for i in ids], chain), (), ())


def record_on(chain: BitcoinNetwork, event_id: str) -> AddressRecord:
    found = event(EVENTS[event_id], chain)
    assert isinstance(found, AddressRecord)
    return found


class OneChain(unittest.TestCase):
    def test_a_view_holds_the_chain_it_was_read_on(self) -> None:
        for chain in ("main", "signet"):
            with self.subTest(chain=chain):
                self.assertEqual(seen(chain, PUBLICATION).chain, chain)

    def test_an_address_record_holds_the_chain_it_was_read_on(self) -> None:
        found = record_on("signet", TB1_RECORD)
        self.assertEqual((found.chain, found.bitcoin_address), ("signet", A))

    def test_a_view_refuses_an_address_record_read_on_another_chain(self) -> None:
        # The record holds a script, which names no network, so only its
        # chain keeps a signet record out of a mainnet View.
        signet = record_on("signet", TB1_RECORD)
        with self.assertRaises(RefusedError):
            view("main", [signet], (), ())


class ATestNetworkKeyOnMainnet(unittest.TestCase):
    """Only address records bind to a chain. A key that published on a test
    network is a publisher on mainnet, that publication included, once it
    signs a mainnet address record (Fuzz Publishing, Publisher). So a test-network loudpi sends to
    its own relay alone, and model-test-network-key-on-mainnet in
    fixtures/model/situations.json grades the mainnet side by the test vectors."""

    def test_on_mainnet_a_tb1_record_makes_no_publisher(self) -> None:
        found = seen("main", PUBLICATION, TB1_RECORD)
        self.assertEqual(found.address_records, ())
        self.assertIsNone(terms.bitcoin_address_of(found, P))
        self.assertFalse(terms.is_publisher(found, P))

    def test_on_mainnet_the_key_publishes_once_it_signs_a_bc1_record(self) -> None:
        found = seen("main", PUBLICATION, TB1_RECORD, BC1_RECORD)
        self.assertEqual(terms.bitcoin_address_of(found, P), A)
        self.assertTrue(terms.is_publisher(found, P))

    def test_on_signet_the_tb1_record_makes_the_key_a_publisher(self) -> None:
        for ids in ((PUBLICATION, TB1_RECORD), (PUBLICATION, TB1_RECORD, BC1_RECORD)):
            with self.subTest(ids=ids):
                found = seen("signet", *ids)
                self.assertEqual([r.id for r in found.address_records], [TB1_RECORD])
                self.assertEqual(terms.bitcoin_address_of(found, P), A)
                self.assertTrue(terms.is_publisher(found, P))


# The prev of the first block: 64 zeros.
ZERO = block_hash("0" * 64)


def hash_of(n: int) -> BlockHash:
    return block_hash(f"{n:064x}")


def txid_of(n: int) -> Txid:
    return txid(f"{0xF0 + n:064x}")


def block(n: int, prev: BlockHash, *txids: int) -> Block:
    """Block n on prev, holding the txids numbered."""
    return Block(hash_of(n), prev, tuple(txid_of(t) for t in txids))


# B1, the first block, then B2 and B3 on it: each holds the txid of its number.
B1 = block(1, ZERO, 1)
B2 = block(2, hash_of(1), 2)
B3 = block(3, hash_of(2), 3)


class BestChain(unittest.TestCase):
    """The best chain is read only when the walk from the tip by prev reaches
    the first block, whose prev is 64 zeros (Definitions And Test Vectors, Best chain and
    confirmed); otherwise there is none, and a chain answer is wrong-tip."""

    def test_the_txids_from_the_tip_down_to_the_first_block(self) -> None:
        self.assertEqual(best_chain(hash_of(3), [B3, B1, B2]), {txid_of(1), txid_of(2), txid_of(3)})

    def test_a_first_block_with_no_txid_is_a_chain_with_none(self) -> None:
        self.assertEqual(best_chain(hash_of(1), [block(1, ZERO)]), frozenset())

    def test_a_block_off_the_path_adds_nothing(self) -> None:
        stale = block(4, hash_of(1), 4)
        self.assertEqual(best_chain(hash_of(2), [B1, B2, B3, stale]), {txid_of(1), txid_of(2)})

    def test_a_tip_the_client_does_not_hold_has_no_best_chain(self) -> None:
        # words-wrong-tip-unheld
        self.assertIsNone(best_chain(hash_of(9), [B1, B2, B3]))

    def test_a_missing_block_below_the_tip_leaves_no_best_chain(self) -> None:
        # words-wrong-tip-gap: a payment in B3, above the missing B2, never counts.
        self.assertIsNone(best_chain(hash_of(3), [B1, B3]))

    def test_a_tip_of_64_zeros_names_no_block_so_no_best_chain(self) -> None:
        self.assertIsNone(best_chain(ZERO, [B1]))

    def test_no_block_at_all_leaves_no_best_chain(self) -> None:
        self.assertIsNone(best_chain(hash_of(1), []))

    def test_a_loop_of_blocks_has_no_best_chain(self) -> None:
        looped = [block(1, hash_of(2), 1), block(2, hash_of(1), 2)]
        self.assertIsNone(best_chain(hash_of(2), looped))

    def test_a_block_that_names_itself_has_no_best_chain(self) -> None:
        self.assertIsNone(best_chain(hash_of(1), [block(1, hash_of(1), 1)]))


class ATransactionGivenTwice(unittest.TestCase):
    """The histories of two Bitcoin addresses can hold the same transaction, so
    a caller that joins them gives it twice."""

    def test_its_sats_count_once(self) -> None:
        patron = key("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
        named = bytes.fromhex(_fuzz.encode(patron))
        tx = Transaction(txid_of(1), (Output(A, sats(1000)), Output(named, sats(0))), ())
        signed = held_events([EVENTS[i] for i in (PUBLICATION, BC1_RECORD)], "main")
        found = view("main", signed, [tx, tx], [tx.txid])
        self.assertEqual(found.transactions, (tx,))
        self.assertEqual(terms.patrons_of(found, P), {patron: 1000})


class NoBestChain(unittest.TestCase):
    """A View with no best chain holds confirmed None: each term that reads
    which transactions are confirmed raises WrongTipError, and every other term
    still answers, since it reads Nostr events alone."""

    def setUp(self) -> None:
        signed = held_events([EVENTS[i] for i in (PUBLICATION, BC1_RECORD)], "main")
        self.view = view("main", signed, (), None)

    def test_the_view_holds_no_confirmed_txids(self) -> None:
        self.assertIsNone(self.view.confirmed)

    def test_each_term_that_reads_the_chain_raises_wrong_tip(self) -> None:
        tx = Transaction(txid_of(1), (), ())
        reads: dict[str, Callable[[], object]] = {
            "patrons_of": lambda: terms.patrons_of(self.view, P),
            "publishers_of": lambda: terms.publishers_of(self.view, P),
            "is_patron": lambda: terms.is_patron(self.view, P),
            "sats_between": lambda: terms.sats_between(self.view, patron=P, publisher=P),
            "proof_counts": lambda: terms.proof_counts(self.view, P, txid_of(1)),
            "is_patronage": lambda: terms.is_patronage(self.view, P, tx, P),
        }
        for name, read in reads.items():
            with self.subTest(term=name), self.assertRaises(WrongTipError):
                read()

    def test_a_term_of_nostr_events_alone_still_answers(self) -> None:
        self.assertTrue(terms.is_publisher(self.view, P))
        self.assertEqual(terms.bitcoin_address_of(self.view, P), A)


class OneRuleTwoReadings(unittest.TestCase):
    """The terms that read a whole View at once answer as the terms that read
    one key, transaction or coordinate, on the View of every test vector."""

    def setUp(self) -> None:
        situations = [vector.situation for vector in test_vectors.load(VECTORS).vectors]
        self.views = [ModelClient(situation).view for situation in situations]

    def test_the_publishers_are_the_keys_that_are_a_publisher(self) -> None:
        for n, found in enumerate(self.views):
            keys = {r.key for r in found.address_records} | {p.key for p in found.publications}
            with self.subTest(view=n):
                self.assertEqual(
                    terms.publishers(found), {k for k in keys if terms.is_publisher(found, k)}
                )

    def test_the_patrons_are_those_each_patronage_names_with_its_net(self) -> None:
        paid = 0
        for n, found in enumerate(self.views):
            if found.confirmed is None:
                continue
            for publisher in terms.publishers(found):
                nets: dict[Key, int] = {}
                for tx in found.transactions:
                    patron = terms.named_key(tx)
                    if patron is not None and terms.is_patronage(found, patron, tx, publisher):
                        nets[patron] = nets.get(patron, 0) + terms.net(found, tx, publisher)
                with self.subTest(view=n, publisher=publisher):
                    self.assertEqual(terms.patrons_of(found, publisher), nets)
                paid += len(nets)
        self.assertGreater(paid, 0)

    def test_a_publication_list_is_a_set_with_an_item_that_makes_it_one(self) -> None:
        for n, found in enumerate(self.views):
            lists = terms.publication_lists(found)
            for at in {held.coordinate for held in found.sets}:
                version = terms.set_version(found, at)
                pointed = () if version is None else version.items
                with self.subTest(view=n, at=at):
                    self.assertEqual(
                        at in lists,
                        any(terms.is_publication(found, i) or i in lists for i in pointed),
                    )


if __name__ == "__main__":
    unittest.main()
