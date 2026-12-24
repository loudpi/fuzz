"""A by-address answer that fills its limit is read further back."""

import unittest
from collections.abc import Sequence
from dataclasses import replace

from loudpi.fuzz import client, drafts
from loudpi.fuzz.model.values import Key, address_text
from loudpi.fuzz.ports import CAP, Filter, RelayAnswer, RelayReport

from .test_kept_mode import READ, Party, Raw, Rig, Served


class Limited(Served):
    """One relay that gives at most limit events a filter, and says so."""

    def __init__(self, events: Sequence[Raw], limit: int) -> None:
        super().__init__(events)
        self.limit = limit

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
        answer = super().query(
            filters, relays, outbox=outbox, timeout=timeout, cap=min(cap, self.limit)
        )
        ids = tuple(str(e["id"]) for e in answer.events)
        capped = len(ids) >= self.limit
        missed = (READ,) if capped else ()
        return RelayAnswer(answer.events, missed, (RelayReport(READ, True, capped, None, ids),))


def junk(party: Party, count: int) -> list[Raw]:
    """Records naming party's address, newer than its own, that do not hold."""
    named = address_text(party.wallet.bitcoin_address, "regtest")
    other = Party()
    signature = other.wallet.sign_message(b"another message")
    draft = drafts.address_record(named, signature, "regtest")
    return [other.sign(draft, 100 + n) for n in range(count)]


class Dropping(Limited):
    """Limited, whose first full page, or first older one, also left an event out as too
    large."""

    def __init__(self, events: Sequence[Raw], limit: int, older: bool) -> None:
        super().__init__(events, limit)
        self.older, self.pages = older, 0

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
        answer = super().query(filters, relays, outbox=outbox, timeout=timeout, cap=cap)
        (report,) = answer.reports
        older = any(f.until is not None for f in filters)
        if older is not self.older or (not older and not report.capped):
            return answer
        self.pages += 1
        if self.pages > 1:
            return answer
        assert report.capped, "a full page"
        report = replace(report, too_large=((1, "0" * 64),))
        return replace(answer, reports=(report,))


class FullAnswer(unittest.TestCase):
    def read(self, count: int) -> tuple[client.Reading, Party, Party]:
        """A read of a key whose address a second key claims too, the claim
        older than count junk records, on a relay giving 3 events a filter."""
        artist, second = Party(), Party()
        events = [artist.record(), second.record(wallet=artist.wallet), *junk(artist, count)]
        rig = Rig(events)
        rig.client.relays = Limited(events, 3)
        return rig.client.read(publishers=[artist.key], timeout=20.0), artist, second

    def test_a_record_behind_a_full_answer_is_read(self) -> None:
        found, artist, second = self.read(5)
        self.assertEqual({r.key for r in found.view.address_records}, {artist.key, second.key})
        self.assertEqual(found.missed.addresses, ())
        self.assertEqual(found.missed.relays, ())

    def test_an_address_not_read_to_the_end_is_missed(self) -> None:
        found, artist, _ = self.read(60)
        self.assertEqual(found.missed.addresses, (artist.wallet.bitcoin_address,))
        self.assertEqual(found.missed.relays, (READ,))

    def test_an_older_page_with_an_event_too_large_leaves_the_address_missed(self) -> None:
        artist, second = Party(), Party()
        events = [artist.record(), second.record(wallet=artist.wallet), *junk(artist, 5)]
        rig = Rig(events)
        rig.client.relays = Dropping(events, 3, older=True)
        found = rig.client.read(publishers=[artist.key], timeout=20.0)
        self.assertEqual(found.missed.addresses, (artist.wallet.bitcoin_address,))
        self.assertEqual(found.missed.relays, (READ,))

    def test_a_full_first_page_with_an_event_too_large_leaves_the_relay_missed(self) -> None:
        artist, second = Party(), Party()
        events = [artist.record(), second.record(wallet=artist.wallet), *junk(artist, 5)]
        rig = Rig(events)
        rig.client.relays = Dropping(events, 3, older=False)
        found = rig.client.read(publishers=[artist.key], timeout=20.0)
        self.assertEqual(found.missed.relays, (READ,))

    def test_a_second_that_fills_an_answer_leaves_the_address_missed(self) -> None:
        artist = Party()
        named = address_text(artist.wallet.bitcoin_address, "regtest")
        other = Party()
        draft = drafts.address_record(named, other.wallet.sign_message(b"x"), "regtest")
        # Five records of one second: no until reaches all of them past 3.
        tied = [Party().sign(draft, 100) for _ in range(5)]
        events = [artist.record(), *tied]
        rig = Rig(events)
        rig.client.relays = Limited(events, 3)
        found = rig.client.read(publishers=[artist.key], timeout=20.0)
        self.assertEqual(found.missed.addresses, (artist.wallet.bitcoin_address,))
        self.assertEqual(found.missed.relays, (READ,))


if __name__ == "__main__":
    unittest.main()
