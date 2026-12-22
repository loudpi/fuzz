"""When a signature is checked at all: not for an address nobody asked for,
once for one that does not hold, and within a read's budget."""

import unittest
from unittest import mock

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import client, drafts, keep
from loudpi.fuzz.model import bip322, curve, events
from loudpi.fuzz.model.values import address_text
from loudpi.fuzz.ports import Filter

from .test_kept_mode import Party, Raw, Rig


def counted() -> mock._patch[mock.MagicMock]:
    return mock.patch.object(curve.Curve, "verify", autospec=True, side_effect=curve.Curve.verify)


def bad_record(party: Party, n: int = 0) -> Raw:
    """A record of the key for its address, signed over another message."""
    signature = party.wallet.sign_message(f"other {n}".encode())
    address = address_text(party.address, "regtest")
    return party.sign(drafts.address_record(address, signature, "regtest"), n + 1)


class Refused(unittest.TestCase):
    def test_a_signature_that_does_not_hold_is_checked_once(self) -> None:
        p = Party()
        bad = bad_record(p)
        with counted() as checks:
            self.assertIsNone(events.held(bad, "regtest"))
            self.assertIsNone(events.held(bad, "regtest"))
        self.assertEqual(checks.call_count, 1)

    def test_the_memory_of_them_is_bounded(self) -> None:
        p = Party()
        with mock.patch.object(bip322, "REFUSED", 3):
            for n in range(5):
                events.held(bad_record(p, n), "regtest")
        self.assertLessEqual(len(bip322._refused), 3)


class Asked(unittest.TestCase):
    def test_a_record_whose_address_was_not_asked_for_is_not_checked(self) -> None:
        q = Party()
        record = q.record()
        asked = [Filter(kinds=(fuzz.ADDRESS_KIND,), tags=(("i", ("bitcoin:address:x",)),))]
        self.assertFalse(keep.names_asked(record, asked, "regtest"))
        own = [Filter(kinds=(fuzz.ADDRESS_KIND,), authors=(q.key,))]
        self.assertTrue(keep.names_asked(record, own, "regtest"))


class ByAddress(unittest.TestCase):
    def test_a_read_checks_no_record_an_address_query_gives_for_another(self) -> None:
        p, q = Party(), Party()
        named = address_text(p.address, "regtest")
        other = address_text(q.address, "regtest")
        tags = (
            ("bitcoin", other),
            ("bip322", q.wallet.sign_message(b"another message")),
            ("i", "bitcoin:address:" + named),
        )
        stray = q.sign(drafts.Draft(fuzz.ADDRESS_KIND, tags, ""))
        rig = Rig([p.record(), stray])
        with counted() as checks:
            found = rig.client.read(publishers=[p.key], timeout=5.0)
        self.assertEqual(len(found.view.address_records), 1)
        self.assertEqual(checks.call_count, 1)


class Budget(unittest.TestCase):
    def test_the_asked_keys_record_is_checked_first_and_the_rest_are_missed(self) -> None:
        p, q = Party(), Party()
        rig = Rig([q.record(), p.record()])
        with mock.patch.object(client, "QUESTION_CHECKS", 1):
            found = rig.client.read(publishers=[p.key, q.key], timeout=5.0)
        self.assertEqual(len(found.view.address_records), 1)
        self.assertEqual(len(found.missed.addresses), 1)
        with mock.patch.object(client, "QUESTION_CHECKS", 100):
            again = rig.client.read(publishers=[p.key, q.key], timeout=5.0)
        self.assertEqual(len(again.view.address_records), 2)
        self.assertEqual(again.missed.addresses, ())


if __name__ == "__main__":
    unittest.main()
