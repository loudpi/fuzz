"""The events as NIP-01 holds them, and NIP-09's deletions as the event
modules read them: ids over NIP-01's serialization, signatures nostr-sdk
checks, and which publications a key withdrew."""

import copy
import json
import unittest
from pathlib import Path

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz.events import deletion, nip01
from loudpi.fuzz.events.nip01 import JsonObject

from .test_test_vectors import VECTORS

ROOT = Path(__file__).resolve().parent.parent / "fixtures"
EVENTS = json.loads((ROOT / "nostr" / "events.json").read_text(encoding="utf-8"))
NAK_EVENTS = [
    json.loads(line)
    for line in (ROOT / "bip340" / "nak_events.jsonl").read_text(encoding="utf-8").splitlines()
]

PUBLISHER = "9a8f3fecf0a3221b02a0da8a37d947d6c23599b6377f2c4ac3f8b594dfd62d4c"

# control holds the id nak 0.21.2 computes, with backspace and form feed
# written raw. NIP-01 escapes them, so the id does not hold.
INVALID = {"tampered_signature", "control"}


def fixtures(*names: str) -> list[JsonObject]:
    return [copy.deepcopy(EVENTS[name]) for name in names]


def unsigned(
    pubkey: str,
    created_at: int,
    tags: list[list[str]],
    content: str = "",
    kind: int = fuzz.PUBLICATION_KIND,
) -> JsonObject:
    """An event with a computed id and no valid signature, for merge rules only."""
    event = {
        "pubkey": pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
        "sig": "00" * 64,
    }
    event["id"] = nip01.event_id(event)
    return event


class EventId(unittest.TestCase):
    def test_matches_nak_for_every_fixture_without_backspace_or_form_feed(self) -> None:
        for name, event in EVENTS.items():
            with self.subTest(name):
                self.assertEqual(nip01.id_holds(event), name != "control")

    def test_an_id_over_raw_backspace_and_form_feed_does_not_hold(self) -> None:
        event = fixtures("control")[0]
        self.assertNotEqual(nip01.event_id(event), event["id"])
        self.assertEqual(nip01.problem(event), "id mismatch")
        self.assertIn(b'"\\b\\f"', nip01.serialize(unsigned(PUBLISHER, 1, [], "\b\f")))

    def test_matches_nak_for_the_bip340_fixtures(self) -> None:
        for event in NAK_EVENTS:
            self.assertEqual(nip01.event_id(event), event["id"])

    def test_escapes_only_the_seven_characters(self) -> None:
        event = unsigned(PUBLISHER, 1, [["t", "\x01"]], 'a"\\\n\r\t\b\f\x7f é')
        self.assertEqual(
            nip01.serialize(event),
            (
                f'[0,"{PUBLISHER}",1,{fuzz.PUBLICATION_KIND},'
                '[["t","\x01"]],"a\\"\\\\\\n\\r\\t\\b\\f\x7f é"]'
            ).encode(),
        )

    def test_differs_from_json_dumps_on_control_characters(self) -> None:
        event = EVENTS["control"]
        dumped = json.dumps(
            [
                0,
                event["pubkey"],
                event["created_at"],
                event["kind"],
                event["tags"],
                event["content"],
            ],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        self.assertNotEqual(dumped, nip01.serialize(event))


class Verify(unittest.TestCase):
    def test_valid_fixtures_verify(self) -> None:
        for name, event in EVENTS.items():
            with self.subTest(name):
                self.assertEqual(nip01.verify(event), name not in INVALID)

    def test_bip340_fixtures_verify(self) -> None:
        for event in NAK_EVENTS:
            self.assertTrue(nip01.verify(event))

    def test_tampered_content_fails(self) -> None:
        event = fixtures("address")[0]
        event["tags"][0][1] = "bitcoin:address:tb1qattacker"
        self.assertEqual(nip01.problem(event), "id mismatch")

    def test_forged_pubkey_fails(self) -> None:
        event = fixtures("wrong_publisher")[0]
        event["pubkey"] = PUBLISHER
        self.assertFalse(nip01.verify(event))

    def test_tampered_content_with_its_own_id_fails(self) -> None:
        # nostr-sdk is not given the content: the id it checks commits to it.
        for event in NAK_EVENTS:
            changed = {**event, "content": event["content"] + "x"}
            changed["id"] = nip01.event_id(changed)
            with self.subTest(event["id"]):
                self.assertIsNone(nip01.problem(event))
                self.assertEqual(nip01.problem(changed), "bad signature")

    def test_borrowed_signature_fails(self) -> None:
        event = fixtures("tie_a")[0]
        event["sig"] = EVENTS["tie_b"]["sig"]
        self.assertEqual(nip01.problem(event), "bad signature")

    def test_malformed_events_fail_without_raising(self) -> None:
        good = EVENTS["publication"]
        broken: list[object] = [
            None,
            [],
            {},
            {k: v for k, v in good.items() if k != "sig"},
            {**good, "id": good["id"].upper()},
            {**good, "pubkey": good["pubkey"][:-2]},
            {**good, "sig": "zz" * 64},
            {**good, "created_at": str(good["created_at"])},
            {**good, "created_at": True},
            {**good, "created_at": -1},
            {**good, "kind": float(fuzz.PUBLICATION_KIND)},
            {**good, "kind": 70000},
            {**good, "tags": [["d", 1]]},
            {**good, "tags": ["d"]},
            {**good, "tags": {}},
            {**good, "content": None},
            {**good, "content": "\ud800"},
            {**good, "pubkey": "f" * 64},
        ]
        for event in broken:
            with self.subTest(event=event):
                self.assertFalse(nip01.verify(event))


PINNED_FILES = (VECTORS, ROOT / "model" / "situations.json")


class Withdrawn(unittest.TestCase):
    """deletion.withdrawn() fills Answer.withdrawn: the publications a
    withdrawal names, by Fuzz Publishing, Withdrawal, whose latest version it
    covers, by Fuzz Publishing, Withdrawn."""

    def test_withdrawn_answers_is_withdrawn_in_every_exam_vector(self) -> None:
        # A query keeps only the events that verify (Definitions And Test
        # Vectors, Event), then reads.
        for path in PINNED_FILES:
            for vector in json.loads(path.read_text(encoding="utf-8"))["vectors"]:
                asked = vector["answers"].get("is_withdrawn", {})
                if not asked:
                    continue
                verified = [e for e in vector["situation"]["events"] if nip01.verify(e)]
                found = deletion.withdrawn(verified, fuzz.PUBLICATION_KIND)
                for coordinate, expected in asked.items():
                    with self.subTest(vector=vector["id"], coordinate=coordinate[-8:]):
                        self.assertEqual(coordinate in found, expected)

    H1, H2 = "11" * 32, "22" * 32

    def at(self, file_hash: str, key: str = PUBLISHER) -> str:
        return f"{fuzz.PUBLICATION_KIND}:{key}:{file_hash}"

    def test_a_deletion_by_event_id_withdraws_nothing(self) -> None:
        publication = unsigned(PUBLISHER, 10, [["d", self.H1]])
        by_id = unsigned(PUBLISHER, 20, [["e", publication["id"]], ["k", "39741"]], kind=5)
        found = deletion.withdrawn([publication, by_id], fuzz.PUBLICATION_KIND)
        self.assertEqual(found, frozenset())

    def test_a_withdrawal_names_each_coordinate_in_an_a_tag(self) -> None:
        events = [
            unsigned(PUBLISHER, 10, [["d", self.H1]]),
            unsigned(PUBLISHER, 10, [["d", self.H2]]),
            unsigned(PUBLISHER, 20, [["a", self.at(self.H1)], ["a", self.at(self.H2)]], kind=5),
        ]
        found = deletion.withdrawn(events, fuzz.PUBLICATION_KIND)
        self.assertEqual(found, {self.at(self.H1), self.at(self.H2)})

    def test_an_a_tag_names_only_its_own_coordinate_character_for_character(self) -> None:
        other = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        events = [
            unsigned(PUBLISHER, 10, [["d", self.H1]]),
            unsigned(PUBLISHER, 20, [["a", self.at(self.H1).upper()]], kind=5),
            unsigned(PUBLISHER, 20, [["a", self.at(self.H1, other)]], kind=5),
        ]
        self.assertEqual(deletion.withdrawn(events, fuzz.PUBLICATION_KIND), frozenset())


class Hidden(unittest.TestCase):
    """deletion.visible() drops what a kind 5 of the same key deletes, as
    NIP-09 says, except where the Fuzz text gives a deletion request no
    effect: an address record (Fuzz Publishing, The Event), and a publication
    (Fuzz Publishing, Withdrawal) or a set (Definitions And Test Vectors, Deletion request) that
    a request names only by event id. It drops an expired event as NIP-40 says,
    except of a kind the Fuzz text reads."""

    H1 = "11" * 32

    def shown(self, *events: JsonObject) -> list[str]:
        return [event["id"] for event in deletion.visible(list(events), 2_000_000_000)]

    def test_a_deletion_by_id_hides_no_publication_and_no_set(self) -> None:
        publication = unsigned(PUBLISHER, 10, [["d", self.H1]])
        a_set = unsigned(PUBLISHER, 10, [["d", "mine"]], kind=30003)
        by_id = unsigned(PUBLISHER, 20, [["e", publication["id"]], ["e", a_set["id"]]], kind=5)
        self.assertEqual(
            self.shown(publication, a_set, by_id), [publication["id"], a_set["id"], by_id["id"]]
        )

    def test_a_deletion_by_coordinate_still_hides_the_versions_it_covers(self) -> None:
        publication = unsigned(PUBLISHER, 10, [["d", self.H1]])
        a_set = unsigned(PUBLISHER, 10, [["d", "mine"]], kind=30003)
        later = unsigned(PUBLISHER, 30, [["d", self.H1]])
        by_coordinate = unsigned(
            PUBLISHER,
            20,
            [
                ["a", f"{fuzz.PUBLICATION_KIND}:{PUBLISHER}:{self.H1}"],
                ["a", f"30003:{PUBLISHER}:mine"],
            ],
            kind=5,
        )
        self.assertEqual(
            self.shown(publication, a_set, later, by_coordinate), [later["id"], by_coordinate["id"]]
        )

    def test_an_expired_publication_or_set_is_still_shown(self) -> None:
        # The Fuzz text's Event: no answer reads an expiration tag (NIP-40),
        # so an expired event still counts.
        publication = unsigned(PUBLISHER, 10, [["d", self.H1], ["expiration", "20"]])
        a_set = unsigned(PUBLISHER, 10, [["d", "mine"], ["expiration", "x"]], kind=30003)
        self.assertEqual(self.shown(publication, a_set), [publication["id"], a_set["id"]])

    def test_an_expired_deletion_of_a_patron_proof_reaches_its_reader(self) -> None:
        # Why: deletion.UNEXPIRED.
        proof = unsigned(PUBLISHER, 10, [["d", "ab" * 32]], kind=fuzz.PATRON_PROOF_KIND)
        by_id = unsigned(PUBLISHER, 20, [["e", proof["id"]], ["expiration", "30"]], kind=5)
        shown = deletion.visible([proof, by_id], 2_000_000_000)
        self.assertEqual([event["id"] for event in shown], [proof["id"], by_id["id"]])
        self.assertEqual(deletion.self_read_deletions(shown), {by_id["id"]})

    def test_an_expired_event_of_a_kind_outside_fuzz_is_gone(self) -> None:
        note = unsigned(PUBLISHER, 10, [["expiration", "20"]], "hello", kind=1)
        self.assertEqual(self.shown(note), [])

    def test_a_deletion_by_id_still_hides_an_event_of_a_kind_outside_fuzz(self) -> None:
        note = unsigned(PUBLISHER, 10, [], "hello", kind=1)
        by_id = unsigned(PUBLISHER, 20, [["e", note["id"]]], kind=5)
        self.assertEqual(self.shown(note, by_id), [by_id["id"]])


if __name__ == "__main__":
    unittest.main()
