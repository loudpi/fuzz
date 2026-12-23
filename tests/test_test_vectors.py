"""The Fuzz text's test vectors read as their format says, and grade a Fuzz client.

The format is "The Format" of the text's test-vectors.md, published beside
the text at https://cassius66.com/posts/fuzz/ and pinned in
tests/test-vectors/; test-vectors.json is in the package, beside
loudpi.fuzz.test_vectors. These tests read the text's own file, and a small
file of their own that asks all fourteen questions, through that module, and
grade answers with it; they never compute an answer themselves.
"""

import copy
import hashlib
import json
import re
import unittest
from collections.abc import Callable, Collection, Mapping, Sequence
from pathlib import Path

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz import test_vectors
from loudpi.fuzz.events.nip01 import JsonObject

ROOT = Path(__file__).resolve().parent.parent
# The test vectors as the public repository of the text's home holds them at
# one commit, copied byte for byte: the JSON into the package, the format into
# tests/test-vectors/. ThePin fails when a copy changes. To move the pin,
# download both files again at the new commit (tests/test-vectors/README says
# how) and write its id and their hashes here.
PINNED = ROOT / "tests" / "test-vectors"
VECTORS = Path(test_vectors.__file__).with_name("test-vectors.json")
FORMAT = PINNED / "test-vectors.md"
# The text's home, which the test vectors sit beside once published.
TEXT_HOME = "https://cassius66.com/posts/fuzz/"
# The public repository the pinned files come from, and its commit.
PINNED_FROM = "cassius66/cassius66.github.io"
PINNED_AT = "444b78b454c9e40955b94104f643d2a001d6a4e0"
PINNED_SHA256 = {
    "test-vectors.json": "650e813083ccf67b673ec7da9a84273df1bd29cb870a3e73e1e8ba74f8cb5b21",
    "test-vectors.md": "12643d6f790393841e78889651a5b6e3732de6f5a19edebf7a55afe3e0c235e9",
}

# Keys of secrets 1, 2 and 3; H1 is the SHA-256 of "exam file one".
P = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
Q = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
S = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
H1 = "c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf"
T1 = "ab" * 32
B1 = "b1" * 32
ZERO = "00" * 32
PUB_P = f"39741:{P}:{H1}"
PUB_S = f"39741:{S}:{H1}"
LIST = f"30003:{Q}:picks"
ADDRESS = "bc1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qk730p9"
SIGNATURE = "smpAUDxbtkfKRWKnajQAlMN2bloW27"
PAID = "5120" + "31" * 32
WALLET = "0014" + "22" * 20
OTHER = "0014" + "33" * 20
SITUATION = {
    "events": [],
    "transactions": [],
    "chain": {"tip": B1, "blocks": [{"hash": B1, "prev": ZERO, "txids": []}]},
    "files": [{"label": "f1", "hash": H1, "bytes": "6578616d2066696c65206f6e65"}],
}
# One vector of each shape, and between them every question of the format.
FULL = {
    "version": "Fuzz 3.0.0",
    "kinds": {"address_record": 3740, "publication": 39741, "patron_proof": 39740},
    "vectors": [
        {
            "id": "reading",
            "about": "Every reading question, with the chain up to the tip read.",
            "situation": SITUATION,
            "answers": {
                "is_publisher": {P: True, Q: False},
                "patrons_of": {P: {Q: 5000}, S: {}},
                "publishers_of": {Q: {P: 5000}},
                "is_withdrawn": {PUB_P: False},
                "proof_counts": [{"key": Q, "txid": T1, "counts": True}],
                "is_publication_list": {LIST: True},
                "items": {LIST: [PUB_S, PUB_P, PUB_S]},
                "is_the_file": {"f1": True},
            },
        },
        {
            "id": "wrong-tip",
            "about": "The chain tip is a block not held, so each chain answer is wrong-tip.",
            "situation": {**SITUATION, "chain": {"tip": "b9" * 32, "blocks": []}},
            "answers": {
                "stops": "wrong-tip",
                "patrons_of": {P: "wrong-tip"},
                "publishers_of": {Q: "wrong-tip"},
                "proof_counts": [{"key": Q, "txid": T1, "counts": "wrong-tip"}],
                "is_publisher": {P: True},
            },
        },
        {
            "id": "publish",
            "about": "A request alone: the publication to sign for H1.",
            "request": {"publish": H1},
            "answers": {"publish": {"kind": 39741, "tags": [["d", H1]], "content": ""}},
        },
        {
            "id": "claim",
            "about": "A request alone: the patron proof to sign for T1.",
            "request": {"claim": T1},
            "answers": {"claim": {"kind": 39740, "tags": [["d", T1]], "content": ""}},
        },
        {
            "id": "address-record",
            "about": "A request alone: the address record to sign.",
            "request": {"address_record": [P, ADDRESS, SIGNATURE]},
            "answers": {
                "address_record": {
                    "kind": 3740,
                    "tags": [
                        ["bitcoin", ADDRESS],
                        ["bip322", SIGNATURE],
                        ["i", f"bitcoin:address:{ADDRESS}"],
                        ["k", "bitcoin:address"],
                    ],
                    "content": "",
                }
            },
        },
        {
            "id": "builds",
            "about": "A payment in Q's name.",
            "request": {
                "name": Q,
                "pay": [[PAID, 5000]],
                "inputs": [[WALLET, 6000]],
                "change": WALLET,
            },
            "answers": {"builds": [["fuzz", Q], [5000, PAID]]},
        },
    ],
}


def full() -> JsonObject:
    return copy.deepcopy(FULL)


def the_questions_of_the_text() -> set[str]:
    """The question names the text's test vectors answer: test-vectors.json's
    answer keys, since the table of questions moved from test-vectors.md to
    Definitions And Test Vectors."""
    found = json.loads(VECTORS.read_text(encoding="utf-8"))
    return {name for vector in found["vectors"] for name in vector["answers"]}


def always(client: object) -> Callable[[test_vectors.Situation | None], object]:
    """A read that gives client for every situation."""
    return lambda situation: client


class Answering:
    """A Fuzz client that answers every question with the answers it is
    handed, and for what it is not handed says no, nobody and nothing."""

    def __init__(self, answers: test_vectors.Answers):
        self.answers = answers

    def is_publisher(self, key: str) -> bool:
        return self.answers.is_publisher.get(key, False)

    def patrons_of(self, key: str) -> Mapping[str, int] | test_vectors.WrongTip:
        return self.answers.patrons_of.get(key, {})

    def publishers_of(self, key: str) -> Mapping[str, int] | test_vectors.WrongTip:
        return self.answers.publishers_of.get(key, {})

    def is_withdrawn(self, coordinate: str) -> bool:
        return self.answers.is_withdrawn.get(coordinate, False)

    def proof_counts(self, key: str, txid: str) -> bool | test_vectors.WrongTip:
        for proof in self.answers.proof_counts:
            if (proof.key, proof.txid) == (key, txid):
                return proof.counts
        return False

    def is_publication_list(self, coordinate: str) -> bool:
        return self.answers.is_publication_list.get(coordinate, False)

    def items(self, coordinate: str) -> Sequence[str]:
        return self.answers.items.get(coordinate, ())

    def stops(self) -> test_vectors.WrongTip | None:
        return self.answers.stops

    def is_the_file(self, label: str) -> bool:
        return self.answers.is_the_file.get(label, False)

    def address_record(self, key: str, address: str, signature: str) -> test_vectors.Template:
        return self.answers.address_record or test_vectors.Template(0, (), "")

    def publish(self, file_hash: str) -> test_vectors.Template:
        return self.answers.publish or test_vectors.Template(0, (), "")

    def claim(self, txid: str) -> test_vectors.Template:
        return self.answers.claim or test_vectors.Template(0, (), "")

    def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
        return list(reversed(self.answers.builds or ()))


def without(*names: str) -> type:
    """Answering with the methods named left out."""
    kept = {k: v for k, v in vars(Answering).items() if k not in names}
    return type("Without", (), kept)


class Publisher:
    """A Fuzz client that answers is_publisher alone, always yes."""

    def is_publisher(self, key: str) -> bool:
        return True


def flipped(answers: test_vectors.Answers) -> test_vectors.Answers:
    """Every answer of answers made wrong."""
    nobody = {"f" * 64: 1}
    elsewhere = "1:" + "f" * 64 + ":x"
    template = test_vectors.Template(0, (), "")
    return test_vectors.Answers(
        is_publisher={k: not v for k, v in answers.is_publisher.items()},
        patrons_of={k: {} if v else nobody for k, v in answers.patrons_of.items()},
        publishers_of={k: {} if v else nobody for k, v in answers.publishers_of.items()},
        is_withdrawn={k: not v for k, v in answers.is_withdrawn.items()},
        proof_counts=tuple(
            test_vectors.ProofAsk(p.key, p.txid, p.counts is False) for p in answers.proof_counts
        ),
        is_publication_list={k: not v for k, v in answers.is_publication_list.items()},
        items={k: (*v, elsewhere) for k, v in answers.items.items()},
        stops=None if answers.stops else test_vectors.WRONG_TIP,
        is_the_file={k: not v for k, v in answers.is_the_file.items()},
        address_record=template,
        publish=template,
        claim=template,
        builds=(*(answers.builds or ()), (1000, OTHER)),
    )


class ThePin(unittest.TestCase):
    """The copy of the test vectors and their format are the text's at PINNED_AT."""

    def test_each_file_is_the_one_pinned(self) -> None:
        for name, sha256 in PINNED_SHA256.items():
            with self.subTest(file=name):
                found = hashlib.sha256(
                    (VECTORS if name == VECTORS.name else FORMAT).read_bytes()
                ).hexdigest()
                self.assertEqual(found, sha256)

    def test_the_note_names_the_home_and_commit_pinned(self) -> None:
        note = (PINNED / "README").read_text(encoding="utf-8")
        self.assertIn(TEXT_HOME, note)
        self.assertIn(PINNED_FROM, note)
        self.assertIn(PINNED_AT, note)


class TheText(unittest.TestCase):
    """The text's own test-vectors.json, as the package ships it."""

    def setUp(self) -> None:
        self.test_vectors = test_vectors.load(VECTORS)
        self.vectors = {vector.id: vector for vector in self.test_vectors.vectors}

    def test_the_exam_file_loads(self) -> None:
        self.assertEqual(self.test_vectors.version, "Fuzz 3.0.0")
        kinds = test_vectors.Kinds(fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND)
        self.assertEqual(self.test_vectors.kinds, kinds)
        self.assertGreaterEqual(len(self.test_vectors.vectors), 30)
        self.assertEqual(len(self.vectors), len(self.test_vectors.vectors))
        for vector in self.test_vectors.vectors:
            with self.subTest(vector=vector.id):
                self.assertTrue(vector.answers.asks())

    def test_the_kinds_are_the_numbers_the_text_fixes(self) -> None:
        text = FORMAT.read_text(encoding="utf-8")
        fixed = re.search(
            r"`address_record` (\d+), `publication` (\d+), `patron_proof` (\d+), as the text fixes",
            text,
        )
        assert fixed is not None
        self.assertEqual(
            tuple(map(int, fixed.groups())),
            (fuzz.ADDRESS_KIND, fuzz.PUBLICATION_KIND, fuzz.PATRON_PROOF_KIND),
        )

    def test_the_questions_are_the_texts(self) -> None:
        self.assertEqual(the_questions_of_the_text(), set(test_vectors.QUESTIONS))

    def test_a_request_alone_has_no_situation(self) -> None:
        vector = self.vectors["pub-publish-one-tag"]
        self.assertIsNone(vector.situation)
        assert vector.request is not None
        self.assertEqual(vector.request.publish, H1)
        self.assertEqual(vector.answers.publish, test_vectors.Template(39741, (("d", H1),), ""))

    def test_offered_bytes_are_read_from_hex(self) -> None:
        vector = self.vectors["words-file-whole"]
        assert vector.situation is not None
        self.assertEqual(
            [(f.label, f.hash, f.bytes) for f in vector.situation.files],
            [("f1", H1, b"exam file one"), ("f2", H1, b"exam f"), ("f3", H1, b"exam file two")],
        )
        self.assertEqual(vector.answers.is_the_file, {"f1": True, "f2": False, "f3": False})

    def test_a_chain_that_cannot_be_read_stops_the_chain_answers(self) -> None:
        vector = self.vectors["words-wrong-tip-gap"]
        self.assertEqual(vector.answers.stops, test_vectors.WRONG_TIP)
        self.assertEqual(vector.answers.patrons_of, {P: test_vectors.WRONG_TIP})
        self.assertEqual(vector.answers.publishers_of, {Q: test_vectors.WRONG_TIP})
        self.assertEqual(vector.answers.is_publisher, {P: True})

    def test_a_client_that_gives_every_answer_passes_every_vector(self) -> None:
        for vector in self.test_vectors.vectors:
            with self.subTest(vector=vector.id):
                client = Answering(vector.answers)
                self.assertEqual(test_vectors.grade(vector, always(client)), [])
                self.assertEqual(test_vectors.skips(vector, client), [])


class Format(unittest.TestCase):
    """A small test vectors file of these tests' own that holds every question."""

    def setUp(self) -> None:
        self.test_vectors = test_vectors.parse(full())
        self.vectors = {vector.id: vector for vector in self.test_vectors.vectors}

    def test_every_question_is_read(self) -> None:
        asked = {q for vector in self.test_vectors.vectors for q in vector.answers.asked()}
        self.assertEqual(asked, set(test_vectors.QUESTIONS))

    def test_the_two_shapes_of_a_vector(self) -> None:
        reading = self.vectors["reading"]
        self.assertIsNotNone(reading.situation)
        self.assertIsNone(reading.request)
        alone = self.vectors["publish"]
        self.assertIsNone(alone.situation)
        self.assertIsNotNone(alone.request)
        record = self.vectors["address-record"].request
        assert record is not None
        self.assertEqual(record.address_record, (P, ADDRESS, SIGNATURE))

    def test_a_situation_and_a_request_together_are_refused(self) -> None:
        # The format's third shape went with the draft's Rule 58.
        found = full()
        found["vectors"][4]["situation"] = SITUATION
        with self.assertRaises(test_vectors.TestVectorsError):
            test_vectors.parse(found)

    def test_an_address_record_request_names_its_key(self) -> None:
        found = full()
        found["vectors"][4]["request"]["address_record"] = [ADDRESS, SIGNATURE]
        with self.assertRaises(test_vectors.TestVectorsError):
            test_vectors.parse(found)

    def test_items_keep_their_order_and_repeats(self) -> None:
        self.assertEqual(self.vectors["reading"].answers.items, {LIST: (PUB_S, PUB_P, PUB_S)})

    def test_a_payment(self) -> None:
        request = self.vectors["builds"].request
        assert request is not None and request.payment is not None
        payment = request.payment
        self.assertEqual(payment.name, Q)
        self.assertEqual(payment.pay, ((PAID, 5000),))
        self.assertEqual(payment.inputs, ((WALLET, 6000),))
        self.assertEqual(payment.change, WALLET)
        self.assertEqual(self.vectors["builds"].answers.builds, (("fuzz", Q), (5000, PAID)))

    def test_a_payjoin_proposal_is_no_longer_in_the_format(self) -> None:
        # The payjoin field went with its three rules.
        found = full()
        found["vectors"][5]["request"]["payjoin"] = {"replace": [[PAID, OTHER]]}
        with self.assertRaises(test_vectors.TestVectorsError):
            test_vectors.parse(found)


class Grade(unittest.TestCase):
    def setUp(self) -> None:
        self.test_vectors = test_vectors.parse(full())
        self.vectors = {vector.id: vector for vector in self.test_vectors.vectors}

    def graded(self, vector: test_vectors.Vector, client: object) -> list[test_vectors.Miss]:
        return test_vectors.grade(vector, lambda situation: client)

    def test_a_client_that_gives_every_answer_passes(self) -> None:
        for vector in self.test_vectors.vectors:
            with self.subTest(vector=vector.id):
                self.assertEqual(self.graded(vector, Answering(vector.answers)), [])

    def test_each_wrong_answer_is_one_miss(self) -> None:
        questions = set()
        for vector in self.test_vectors.vectors:
            with self.subTest(vector=vector.id):
                misses = self.graded(vector, Answering(flipped(vector.answers)))
                self.assertEqual(len(misses), vector.answers.asks())
                self.assertTrue(all(miss.vector == vector.id for miss in misses))
                questions |= {miss.question for miss in misses}
        self.assertEqual(questions, set(test_vectors.QUESTIONS))

    def test_a_client_skips_only_what_rule_1_lets_it_skip(self) -> None:
        vector = self.vectors["reading"]
        self.assertEqual(test_vectors.answered(Publisher()), frozenset({"is_publisher"}))
        misses = self.graded(vector, Publisher())
        self.assertEqual(
            [(m.question, m.got) for m in misses],
            [
                ("is_publisher", True),
                ("patrons_of", test_vectors.NO_METHOD),
                ("publishers_of", test_vectors.NO_METHOD),
                ("is_withdrawn", test_vectors.NO_METHOD),
                ("proof_counts", test_vectors.NO_METHOD),
            ],
        )
        self.assertEqual(
            test_vectors.skips(vector, Publisher()),
            ["is_publication_list", "items", "is_the_file"],
        )

    def test_stops_is_never_skipped(self) -> None:
        vector = self.vectors["wrong-tip"]

        client = without("stops")(vector.answers)
        misses = self.graded(vector, client)
        self.assertEqual([(m.question, m.got) for m in misses], [("stops", test_vectors.NO_METHOD)])
        self.assertEqual(test_vectors.skips(vector, client), [])

    def test_a_client_that_reads_lists_answers_both_list_questions(self) -> None:
        vector = self.vectors["reading"]

        client = without("items")(vector.answers)
        misses = self.graded(vector, client)
        self.assertEqual([(m.question, m.got) for m in misses], [("items", test_vectors.NO_METHOD)])
        self.assertEqual(test_vectors.skips(vector, client), [])

    def test_a_client_that_answers_nothing_asked_skips_the_vector(self) -> None:
        vector = self.vectors["publish"]
        self.assertEqual(self.graded(vector, Publisher()), [])
        self.assertEqual(test_vectors.skips(vector, Publisher()), ["publish"])

    def test_the_client_reads_the_situation_it_is_graded_on(self) -> None:
        seen: list[test_vectors.Situation | None] = []

        def read(situation: test_vectors.Situation | None) -> Answering:
            seen.append(situation)
            return Answering(test_vectors.Answers())

        for name in ("reading", "publish", "wrong-tip"):
            test_vectors.grade(self.vectors[name], read)
        self.assertEqual(
            seen,
            [self.vectors["reading"].situation, None, self.vectors["wrong-tip"].situation],
        )

    def test_a_sats_table_where_the_chain_cannot_be_read_misses(self) -> None:
        vector = self.vectors["wrong-tip"]

        class Counting(Answering):
            def patrons_of(self, key: str) -> Mapping[str, int] | test_vectors.WrongTip:
                return {Q: 5000}

        misses = self.graded(vector, Counting(vector.answers))
        self.assertEqual([(m.question, m.expected) for m in misses], [("patrons_of", "wrong-tip")])

    def test_items_compare_in_order(self) -> None:
        vector = self.vectors["reading"]

        class Sorted(Answering):
            def items(self, coordinate: str) -> Sequence[str]:
                return sorted(super().items(coordinate))

        self.assertEqual(
            [m.question for m in self.graded(vector, Sorted(vector.answers))], ["items"]
        )

    def test_outputs_compare_in_any_order_and_each_counts(self) -> None:
        vector = self.vectors["builds"]
        answers = vector.answers

        class Doubled(Answering):
            def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
                return [*super().builds(payment), (5000, PAID)]

        self.assertEqual(self.graded(vector, Answering(answers)), [])
        self.assertEqual([m.question for m in self.graded(vector, Doubled(answers))], ["builds"])

    def test_the_client_is_asked_with_the_request(self) -> None:
        asked: list[tuple[object, ...]] = []

        class Asked(Answering):
            def publish(self, file_hash: str) -> test_vectors.Template:
                asked.append(("publish", file_hash))
                return super().publish(file_hash)

            def claim(self, txid: str) -> test_vectors.Template:
                asked.append(("claim", txid))
                return super().claim(txid)

            def address_record(
                self, key: str, address: str, signature: str
            ) -> test_vectors.Template:
                asked.append(("address_record", key, address, signature))
                return super().address_record(key, address, signature)

            def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
                asked.append(("builds", payment))
                return super().builds(payment)

        for name in ("publish", "claim", "address-record", "builds"):
            vector = self.vectors[name]
            self.graded(vector, Asked(vector.answers))
        request = self.vectors["builds"].request
        assert request is not None
        payment = request.payment
        self.assertEqual(
            asked,
            [
                ("publish", H1),
                ("claim", T1),
                ("address_record", P, ADDRESS, SIGNATURE),
                ("builds", payment),
            ],
        )

    def test_the_change_is_left_out(self) -> None:
        vector = self.vectors["builds"]

        class WithChange(Answering):
            def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
                return [*super().builds(payment), (900, payment.change)]

        self.assertEqual(self.graded(vector, WithChange(vector.answers)), [])

    def test_a_fuzz_output_is_read_by_its_key_whatever_its_sats(self) -> None:
        vector = self.vectors["builds"]
        script = fuzz.encode(Q)

        class Paid(Answering):
            def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
                return [(546, script), (5000, PAID)]

        self.assertEqual(self.graded(vector, Paid(vector.answers)), [])

    def test_another_op_return_output_is_not_asked(self) -> None:
        vector = self.vectors["builds"]

        class Noted(Answering):
            def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
                return [*super().builds(payment), ("op_return", "00"), (0, "6a0100")]

        self.assertEqual(self.graded(vector, Noted(vector.answers)), [])

    def test_two_fuzz_outputs_miss(self) -> None:
        vector = self.vectors["builds"]

        class Twice(Answering):
            def builds(self, payment: test_vectors.Payment) -> Collection[test_vectors.Output]:
                return [*super().builds(payment), ("fuzz", Q)]

        self.assertEqual(
            [m.question for m in self.graded(vector, Twice(vector.answers))], ["builds"]
        )

    def test_content_is_not_read(self) -> None:
        record = test_vectors.Template(3740, (("bitcoin", ADDRESS), ("bip322", SIGNATURE)), "hello")
        self.assertEqual(
            self.graded(self.vectors["address-record"], Fixed(address_record=record)), []
        )
        proof = test_vectors.Template(39740, (("d", T1),), "hello")
        self.assertEqual(self.graded(self.vectors["claim"], Fixed(claim=proof)), [])

    def test_a_simple_signature_reads_the_same_with_or_without_its_prefix(self) -> None:
        vector = self.vectors["address-record"]
        bare = test_vectors.Template(3740, (("bitcoin", ADDRESS), ("bip322", SIGNATURE[3:])), "")
        self.assertEqual(self.graded(vector, Fixed(address_record=bare)), [])
        full = test_vectors.Template(
            3740, (("bitcoin", ADDRESS), ("bip322", "ful" + SIGNATURE[3:])), ""
        )
        self.assertEqual(len(self.graded(vector, Fixed(address_record=full))), 1)

    def test_a_publication_is_read_not_compared_whole(self) -> None:
        # Its tags are not compared one for one, its content not at all.
        vector = self.vectors["publish"]
        tagged = test_vectors.Template(39741, (("d", H1), ("title", "One")), "words")
        self.assertEqual(self.graded(vector, Fixed(publish=tagged)), [])
        other = test_vectors.Template(39741, (("d", "cd" * 32),), "")
        self.assertEqual(
            [m.question for m in self.graded(vector, Fixed(publish=other))], ["publish"]
        )

    def test_an_address_record_is_read_not_compared_tag_for_tag(self) -> None:
        vector = self.vectors["address-record"]
        plain = test_vectors.Template(
            3740, (("bip322", SIGNATURE), ("bitcoin", ADDRESS.upper())), ""
        )
        self.assertEqual(self.graded(vector, Fixed(address_record=plain)), [])

    def test_an_expiration_tag_is_not_read(self) -> None:
        # The ban on an expiring address record or patron proof is cut
        #: the text reads the event as asked.
        vector = self.vectors["address-record"]
        tags = (("bitcoin", ADDRESS), ("bip322", SIGNATURE), ("expiration", "1793000000"))
        expiring = test_vectors.Template(3740, tags, "")
        self.assertEqual(self.graded(vector, Fixed(address_record=expiring)), [])
        proof = test_vectors.Template(39740, (("d", T1), ("expiration", "1793000000")), "")
        self.assertEqual(self.graded(self.vectors["claim"], Fixed(claim=proof)), [])

    def test_an_address_record_of_another_address_or_signature_misses(self) -> None:
        vector = self.vectors["address-record"]
        for tags in (
            (("bitcoin", ADDRESS[:-1] + "q"), ("bip322", SIGNATURE)),
            (("bitcoin", ADDRESS), ("bip322", SIGNATURE + "A")),
            (("bitcoin", ADDRESS), ("bitcoin", ADDRESS), ("bip322", SIGNATURE)),
            (("bitcoin", ADDRESS),),
        ):
            with self.subTest(tags=tags):
                wrong = test_vectors.Template(3740, tags, "")
                self.assertEqual(len(self.graded(vector, Fixed(address_record=wrong))), 1)

    def test_a_patron_proof_may_carry_a_p_tag(self) -> None:
        vector = self.vectors["claim"]
        tagged = test_vectors.Template(39740, (("d", T1), ("p", P)), "")
        self.assertEqual(self.graded(vector, Fixed(claim=tagged)), [])

    def test_a_patron_proof_of_another_shape_misses(self) -> None:
        vector = self.vectors["claim"]
        for template in (
            test_vectors.Template(39740, (("d", T1), ("d", T1)), ""),
            test_vectors.Template(39740, (("d", "cd" * 32),), ""),
            test_vectors.Template(39741, (("d", T1),), ""),
        ):
            with self.subTest(template=template):
                self.assertEqual(len(self.graded(vector, Fixed(claim=template))), 1)


class Fixed:
    """A Fuzz client of the building part that gives one answer to each request."""

    def __init__(
        self,
        *,
        publish: test_vectors.Template | None = None,
        claim: test_vectors.Template | None = None,
        address_record: test_vectors.Template | None = None,
    ):
        self.answers = (publish, claim, address_record)

    def publish(self, file_hash: str) -> test_vectors.Template:
        return self.answers[0] or test_vectors.Template(0, (), "")

    def claim(self, txid: str) -> test_vectors.Template:
        return self.answers[1] or test_vectors.Template(0, (), "")

    def address_record(self, key: str, address: str, signature: str) -> test_vectors.Template:
        return self.answers[2] or test_vectors.Template(0, (), "")


class Refuse(unittest.TestCase):
    def setUp(self) -> None:
        self.file = full()
        self.vectors = self.file["vectors"]
        self.answers = self.vectors[0]["answers"]

    def refused(self) -> None:
        with self.assertRaises(test_vectors.TestVectorsError):
            test_vectors.parse(self.file)

    def test_the_texts_file_loads_as_it_is(self) -> None:
        test_vectors.parse(json.loads(VECTORS.read_text(encoding="utf-8")))

    def test_a_question_the_format_does_not_name(self) -> None:
        self.answers["is_patron"] = {}
        self.refused()

    def test_sats_not_above_zero(self) -> None:
        self.answers["patrons_of"][P][Q] = 0
        self.refused()

    def test_a_key_in_capitals(self) -> None:
        self.answers["is_publisher"][P.upper()] = self.answers["is_publisher"].pop(P)
        self.refused()

    def test_a_vector_id_used_twice(self) -> None:
        self.vectors.append(self.vectors[0])
        self.refused()

    def test_a_block_without_its_prev(self) -> None:
        self.vectors[0]["situation"] = copy.deepcopy(SITUATION)
        del self.vectors[0]["situation"]["chain"]["blocks"][0]["prev"]
        self.refused()

    def test_a_situation_without_files(self) -> None:
        self.vectors[0]["situation"] = {k: v for k, v in SITUATION.items() if k != "files"}
        self.refused()

    def test_offered_bytes_not_in_hex(self) -> None:
        self.vectors[0]["situation"] = copy.deepcopy(SITUATION)
        self.vectors[0]["situation"]["files"][0]["bytes"] = "exam file one"
        self.refused()

    def test_a_file_asked_about_that_is_not_offered(self) -> None:
        self.answers["is_the_file"]["f9"] = True
        self.refused()

    def test_a_vector_with_neither_situation_nor_request(self) -> None:
        del self.vectors[0]["situation"]
        self.refused()

    def test_a_reading_answer_without_a_situation(self) -> None:
        self.vectors[2]["answers"]["is_publisher"] = {P: True}
        self.refused()

    def test_a_building_answer_without_its_request(self) -> None:
        self.vectors[3]["answers"]["publish"] = self.vectors[2]["answers"]["publish"]
        self.refused()

    def test_a_request_of_two_kinds(self) -> None:
        self.vectors[2]["request"]["claim"] = T1
        self.refused()

    def test_stops_other_than_wrong_tip(self) -> None:
        self.vectors[1]["answers"]["stops"] = "fine"
        self.refused()

    def test_wrong_tip_without_stops_is_allowed(self) -> None:
        del self.vectors[1]["answers"]["stops"]
        vector = test_vectors.parse(self.file).vectors[1]
        self.assertIsNone(vector.answers.stops)
        self.assertEqual(vector.answers.patrons_of, {P: test_vectors.WRONG_TIP})

    def test_kinds_other_than_the_texts(self) -> None:
        self.file["kinds"]["publication"] = 30023
        self.refused()

    def test_stops_with_a_chain_answer_that_still_counts(self) -> None:
        self.vectors[1]["answers"]["patrons_of"] = {P: {Q: 5000}}
        self.refused()

    def test_wrong_tip_for_a_question_that_does_not_read_the_chain(self) -> None:
        self.vectors[1]["answers"]["is_publisher"] = {P: "wrong-tip"}
        self.refused()

    def test_an_output_of_no_form(self) -> None:
        self.vectors[5]["answers"]["builds"].append(["split", Q])
        self.refused()

    def test_a_refusal_in_place_of_an_address_record(self) -> None:
        # "refuses" went with the draft's Rule 58.
        self.vectors[4]["answers"]["address_record"] = "refuses"
        self.refused()

    def test_an_event_to_sign_without_content(self) -> None:
        del self.vectors[2]["answers"]["publish"]["content"]
        self.refused()


if __name__ == "__main__":
    unittest.main()
