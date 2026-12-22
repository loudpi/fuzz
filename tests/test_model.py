"""The typed model of Fuzz sits Fuzz Test Vectors.

Each test grades the model's Fuzz client, loudpi.fuzz.model.client.ModelClient,
against every test vector of tests/test-vectors/test-vectors.json, the text's
(https://cassius66.com/posts/fuzz/, the test vectors beside it), and of
fixtures/model/situations.json, the model's own edges in the same format,
one question at a time, so a failure names the question the model answers
wrong. The model answers the reading questions it has a method for; the
vectors it does not pass are named in NOT_PASSED, with why, and a change in
either direction fails. The test vectors run on the pure core: graded in a fresh
interpreter, it loads none of the network clients and no library that
reaches the network.
"""

import json
import subprocess
import sys
import unittest
from dataclasses import dataclass
from pathlib import Path

from loudpi.fuzz import test_vectors
from loudpi.fuzz.model.client import ModelClient

from .test_package import PYPROJECT, admits, release, table_rows
from .test_test_vectors import VECTORS

CORE = Path(__file__).resolve().parent.parent
FILES = (VECTORS, CORE / "fixtures" / "model" / "situations.json")
# The three counts over the 126 test vectors: those the
# model passes, those it fails, and those it is not asked, since Definitions And Test Vectors,
# Conformance And Test Vectors lets it skip every question of them. The
# README's table says them.
PASSED, FAILED, NOT_ASKED = 126, 0, 0
FAIL, SKIP = "fail", "skip"
# The test vectors the model does not pass: the questions it misses or skips
# in each, whether that is a fail or a skip, and why.
# None since build step 16: model.script runs P2SH and P2WSH scripts.
NOT_PASSED: dict[str, tuple[list[str], str, str]] = {}
# The network clients of loudpi-fuzz. The
# standard library's socket and ssl are not among them: nostr-sdk and
# bdkpython load asyncio, and with it both, when imported, and the audit
# hook in GRADE checks that nothing reaches the network instead.
NETWORK = (
    "loudpi.fuzz.adapters",
    "loudpi.fuzz.blossom",
)
# Grades every vector of the files named in a fresh interpreter, and prints
# each miss and skip by vector and question, and every module loaded. An
# audit hook, installed first, refuses a socket made, a connect and a name
# looked up, so a grade that reaches for the network fails. The hook sees
# Python's sockets alone, not those of nostr-sdk's and bdkpython's Rust
# code; grading calls none of their network code.
GRADE = """
import json, sys
from pathlib import Path

REFUSED = {"socket.__new__", "socket.connect", "socket.getaddrinfo", "socket.gethostbyname"}


def offline(event, args):
    if event in REFUSED:
        raise RuntimeError(f"grading reached for the network: {event}")


sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
from loudpi.fuzz import test_vectors
from loudpi.fuzz.model.client import ModelClient
found = []
for path in sys.argv[2:]:
    for vector in test_vectors.load(Path(path)).vectors:
        found += [[m.vector, m.question] for m in test_vectors.grade(vector, ModelClient)]
        found += [[vector.id, q] for q in test_vectors.skips(vector, ModelClient(vector.situation))]
print(json.dumps({"found": found, "loaded": sorted(sys.modules)}))
"""


def vectors() -> list[test_vectors.Vector]:
    return [vector for path in FILES for vector in test_vectors.load(path).vectors]


@dataclass(frozen=True)
class Graded:
    """What the model made of one vector: the answers it misses, and the
    questions it skips."""

    vector: test_vectors.Vector
    misses: list[test_vectors.Miss]
    skips: list[str]


# Every vector of FILES, graded once: a sitting takes a second.
GRADED: list[Graded] = []


def setUpModule() -> None:
    for vector in vectors():
        skipped = test_vectors.skips(vector, ModelClient(vector.situation))
        GRADED.append(Graded(vector, test_vectors.grade(vector, ModelClient), list(skipped)))
    unittest.addModuleCleanup(GRADED.clear)


def misses(question: str) -> list[test_vectors.Miss]:
    """Every answer of the model to question that differs from a test
    vector's, but in the vectors of NOT_PASSED."""
    return [
        miss
        for graded in GRADED
        if graded.vector.id not in NOT_PASSED
        for miss in graded.misses
        if miss.question == question
    ]


PASSED_KEY = "pass"


def sitting() -> dict[str, int]:
    """How many pinned test vectors the model passes, fails and
    is not asked: a vector whose every question it may skip is not asked, and
    one it misses or skips a question of is failed."""
    found = {PASSED_KEY: 0, FAIL: 0, SKIP: 0}
    pinned = {vector.id for vector in test_vectors.load(VECTORS).vectors}
    for graded in GRADED:
        if graded.vector.id not in pinned:
            continue
        if set(graded.skips) == set(graded.vector.answers.asked()):
            found[SKIP] += 1
        elif graded.skips or graded.misses:
            found[FAIL] += 1
        else:
            found[PASSED_KEY] += 1
    return found


def not_passed() -> dict[str, list[str]]:
    """Each vector the model misses or skips a question of, with those questions."""
    found: dict[str, list[str]] = {}
    for graded in GRADED:
        missed = [miss.question for miss in graded.misses]
        if missed or graded.skips:
            found[graded.vector.id] = sorted(set(missed + graded.skips))
    return found


class Sitting(unittest.TestCase):
    maxDiff = None

    def test_the_vectors_not_passed_are_the_known_ones(self) -> None:
        self.assertEqual(
            not_passed(), {k: questions for k, (questions, _, _) in NOT_PASSED.items()}
        )

    def test_the_counts_are_the_sitting_and_the_readmes(self) -> None:
        found = sitting()
        self.assertEqual((found[PASSED_KEY], found[FAIL], found[SKIP]), (PASSED, FAILED, NOT_ASKED))
        self.assertEqual(sum(found.values()), len(test_vectors.load(VECTORS).vectors))
        tagged = {vector_id: tag for vector_id, (_, tag, _) in NOT_PASSED.items()}
        pinned = {vector.id for vector in test_vectors.load(VECTORS).vectors}
        self.assertEqual(
            (FAILED, NOT_ASKED),
            tuple(
                sum(1 for v, t in tagged.items() if t == tag and v in pinned)
                for tag in (FAIL, SKIP)
            ),
        )
        version = release(PYPROJECT["project"]["version"])
        [row] = [row for row in table_rows() if admits(row[0], version)]
        self.assertEqual(row[2:], [str(PASSED), str(FAILED), str(NOT_ASKED)])

    def test_the_known_ones_are_vectors_of_the_exam(self) -> None:
        ids = {vector.id for vector in vectors()}
        self.assertLessEqual(set(NOT_PASSED), ids)

    def test_every_question_the_model_answers_is_asked(self) -> None:
        asked = {question for vector in vectors() for question in vector.answers.asked()}
        self.assertLessEqual(test_vectors.answered(ModelClient(None)), asked)

    def test_the_model_answers_the_questions_it_reads_and_drafts(self) -> None:
        self.assertEqual(
            test_vectors.answered(ModelClient(None)),
            {
                "is_publisher",
                "patrons_of",
                "publishers_of",
                "is_withdrawn",
                "proof_counts",
                "is_publication_list",
                "items",
                "stops",
                "is_the_file",
                "address_record",
                "publish",
                "claim",
                "builds",
            },
        )

    def test_the_model_answers_is_publisher(self) -> None:
        self.assertEqual(misses("is_publisher"), [])

    def test_the_model_answers_patrons_of(self) -> None:
        self.assertEqual(misses("patrons_of"), [])

    def test_the_model_answers_publishers_of(self) -> None:
        self.assertEqual(misses("publishers_of"), [])

    def test_the_model_answers_proof_counts(self) -> None:
        self.assertEqual(misses("proof_counts"), [])

    def test_the_model_answers_is_withdrawn(self) -> None:
        self.assertEqual(misses("is_withdrawn"), [])

    def test_the_model_answers_is_publication_list(self) -> None:
        self.assertEqual(misses("is_publication_list"), [])

    def test_the_model_answers_items(self) -> None:
        self.assertEqual(misses("items"), [])

    def test_the_exam_runs_on_the_pure_core_with_no_network(self) -> None:
        """The test vectors are graded in a fresh interpreter whose audit hook refuses
        any Python socket, connect or name lookup, and loads no network
        client of the library. The hook cannot see the Rust sockets of
        nostr-sdk and bdkpython; grading never calls their network code."""
        done = subprocess.run(
            [sys.executable, "-I", "-c", GRADE, str(CORE / "src"), *map(str, FILES)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        found = json.loads(done.stdout)
        self.assertEqual([f for f in found["found"] if f[0] not in NOT_PASSED], [])
        network = [
            name
            for name in found["loaded"]
            if any(name == root or name.startswith(root + ".") for root in NETWORK)
        ]
        self.assertEqual(network, [])


if __name__ == "__main__":
    unittest.main()
