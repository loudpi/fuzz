"""The drafts: the events a Fuzz client asks a Nostr public key to sign,
before it is signed, and the no-key path through them.

A draft is the kind, tags and content of one event. unsigned() adds the key
and created_at, so a NIP-07 or NIP-46 signer can sign it whole. No draft
holds an expiration tag (Fuzz Publishing, The Event; Fuzz Patronage, Patron
Proof) or an alt tag, which loudpi adds.
"""

import unittest

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import drafts
from loudpi.fuzz.model import events, values
from loudpi.fuzz.model.values import (
    BitcoinAddress,
    EventId,
    FileHash,
    Key,
    RefusedError,
    Seconds,
    Txid,
)

P = Key("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
Q = Key("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
FILE = FileHash("c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf")
TXID = Txid("8ec57a3693b9c361d448cec032b65828690dac170b1219b9a33a790e59589a7e")
TAPROOT = "bc1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qk730p9"
SIGNATURE = (
    "smpAUDxbtkfKRWKnajQAlMN2bloW27/gigBptLZufS8VshYDGDjVdBZohmDWVGGTf/uK9fWNRfdHGmIAlWNXDyf6cdl"
)


def publication(key: Key, file: FileHash, at: int = 0) -> events.Publication:
    coordinate = values.coordinate_of(fuzz.PUBLICATION_KIND, key, file)
    return events.Publication(EventId("ab" * 32), key, Seconds(at), file, coordinate)


def record(key: Key, address: BitcoinAddress) -> events.AddressRecord:
    return events.AddressRecord(EventId("cd" * 32), key, Seconds(0), "main", address)


class Unsigned(unittest.TestCase):
    def test_a_draft_becomes_a_whole_unsigned_event(self) -> None:
        draft = drafts.publication(FILE)
        self.assertEqual(
            draft.unsigned(P, Seconds(1793000000)),
            {
                "pubkey": P,
                "created_at": 1793000000,
                "kind": fuzz.PUBLICATION_KIND,
                "tags": [["d", FILE]],
                "content": "",
            },
        )

    def test_the_unsigned_event_is_a_copy(self) -> None:
        draft = drafts.publication(FILE)
        unsigned = draft.unsigned(P, Seconds(0))
        tags = unsigned["tags"]
        assert isinstance(tags, list)
        tags.append(["alt", "a file"])
        self.assertEqual(draft.tags, (("d", FILE),))


class Publication(unittest.TestCase):
    def test_one_d_tag_and_no_content(self) -> None:
        # Fuzz Publishing, Publication: the file's hash in one d tag.
        draft = drafts.publication(FILE)
        self.assertEqual((draft.kind, draft.tags, draft.content), (39741, (("d", FILE),), ""))


class PatronProof(unittest.TestCase):
    def test_one_d_tag_and_no_expiration(self) -> None:
        # Fuzz Patronage, Patron Proof: the txid in one d tag, and no expiration.
        draft = drafts.patron_proof(TXID)
        self.assertEqual((draft.kind, draft.tags, draft.content), (39740, (("d", TXID),), ""))


class AddressRecord(unittest.TestCase):
    def test_the_tags_rule_12_names(self) -> None:
        draft = drafts.address_record(TAPROOT.upper(), SIGNATURE, "main")
        self.assertEqual(draft.kind, 3740)
        self.assertEqual(
            draft.tags,
            (
                ("bitcoin", TAPROOT),
                ("bip322", SIGNATURE),
                ("i", "bitcoin:address:" + TAPROOT),
                ("k", "bitcoin:address"),
            ),
        )
        self.assertEqual(draft.content, "")

    def test_an_address_of_another_network_is_refused(self) -> None:
        with self.assertRaises(RefusedError):
            drafts.address_record(TAPROOT, SIGNATURE, "signet")


class Withdrawal(unittest.TestCase):
    def test_an_a_and_an_e_tag_per_publication_and_one_k_tag(self) -> None:
        one, two = publication(P, FILE), publication(P, FileHash("ef" * 32), 1)
        draft = drafts.withdrawal(one, two)
        self.assertEqual(draft.kind, 5)
        self.assertEqual(
            draft.tags,
            (
                ("a", one.coordinate),
                ("e", one.id),
                ("a", two.coordinate),
                ("e", two.id),
                ("k", "39741"),
            ),
        )

    def test_none_or_two_keys_are_refused(self) -> None:
        with self.assertRaises(RefusedError):
            drafts.withdrawal()
        with self.assertRaises(RefusedError):
            drafts.withdrawal(publication(P, FILE), publication(Q, FILE))


class NoExpiration(unittest.TestCase):
    def test_no_draft_holds_an_expiration_or_alt_tag(self) -> None:
        made = [
            drafts.publication(FILE),
            drafts.patron_proof(TXID),
            drafts.address_record(TAPROOT, SIGNATURE, "main"),
            drafts.withdrawal(publication(P, FILE)),
        ]
        for draft in made:
            with self.subTest(kind=draft.kind):
                self.assertFalse({"expiration", "alt"} & {tag[0] for tag in draft.tags})


if __name__ == "__main__":
    unittest.main()
