"""The proof of key and the key proof: NIP-98 kind 27235 events, loudpi.fuzz.events.proofs."""

import json
import unittest
from pathlib import Path

from loudpi.fuzz import events
from loudpi.fuzz.adapters import _outbox as relays
from loudpi.fuzz.events import deletion, patron_proof, proofs

ROOT = Path(__file__).resolve().parent.parent
# Proofs of key nak signed over one URL (fixtures/proofs/README).
PROOFS = json.loads((ROOT / "fixtures" / "proofs" / "events.json").read_text())
PROOF_URL = "https://example.com/proof/"
PROOF_KEY = "22118e0d4acf97fb98ec2acf2454942bd54ce64057737651f4f914f2053cce59"


class Templates(unittest.TestCase):
    def test_a_key_proof_is_a_post_with_no_content(self) -> None:
        self.assertEqual(
            proofs.template(PROOF_URL, 5),
            {
                "kind": 27235,
                "created_at": 5,
                "tags": [["u", PROOF_URL], ["method", "POST"]],
                "content": "",
            },
        )

    def test_a_proof_of_key_is_a_get_with_its_statement(self) -> None:
        self.assertEqual(
            proofs.proof_template(PROOF_URL, "Mine.", 5),
            {
                "kind": 27235,
                "created_at": 5,
                "tags": [["u", PROOF_URL], ["method", "GET"]],
                "content": "Mine.",
            },
        )

    def test_no_kind_is_registered_for_a_key_proof(self) -> None:
        # A key proof is never sent to a relay, so with every area module of
        # the core loaded, the event registry holds no kind for it.
        for kind in (patron_proof.PATRON_PROOF, deletion.DELETION, relays.RELAY_LIST):
            self.assertIsNotNone(events.registered(kind))
        self.assertIsNone(events.registered(proofs.KIND))


class Problems(unittest.TestCase):
    def test_each_problem_names_its_cause(self) -> None:
        event = PROOFS["proof"]
        self.assertIsNone(proofs.problem(event, PROOF_URL, PROOF_KEY))
        cases = {
            "a proof is kind 27235": ({**event, "kind": 1}, PROOF_URL, PROOF_KEY),
            "the proof is signed by another key": (
                PROOFS["proof-by-another-key"],
                PROOF_URL,
                PROOF_KEY,
            ),
            "the proof names another URL": (event, PROOF_URL + "x/", PROOF_KEY),
            "the proof names another method": (
                {**event, "tags": [["u", PROOF_URL], ["method", "POST"]]},
                PROOF_URL,
                PROOF_KEY,
            ),
        }
        for words, (given, url, key) in cases.items():
            with self.subTest(words):
                self.assertEqual(proofs.problem(given, url, key), words)

    def test_tags_reads_each_u_and_method_in_order(self) -> None:
        self.assertEqual(proofs.tags(PROOFS["proof"]), ([PROOF_URL], ["GET"]))
        event = {"tags": [["method", "POST"], ["u", "a"], ["x", "b"], ["u", "c"]]}
        self.assertEqual(proofs.tags(event), (["a", "c"], ["POST"]))


if __name__ == "__main__":
    unittest.main()
