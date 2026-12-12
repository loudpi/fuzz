"""The key proof check, its vectors and its one-time challenge, and the proof of key's check.

fixtures/keyproof/vectors.json holds the thirteen vectors of the key proof,
signed by nak. Each reader vector runs its requests in order against the live
challenges it names, at its now, and must give each outcome, with the key on
valid, and leave exactly the live challenges it lists. The writer vector
checks the template a reader offers to sign.

One proof sent many times at once is checked with real threads: exactly one
request is valid.
"""

import ast
import base64
import json
import threading
import unittest
from pathlib import Path

from loudpi.fuzz import _keyproof as keyproof
from loudpi.fuzz import events
from loudpi.fuzz.adapters import _outbox as relays
from loudpi.fuzz.events import deletion, patron_proof, proofs
from loudpi.fuzz.events.nip01 import JsonObject

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / "fixtures" / "keyproof" / "vectors.json").read_text())
# Proofs of key nak signed over one URL (fixtures/proofs/README).
PROOFS = json.loads((ROOT / "fixtures" / "proofs" / "events.json").read_text())
PROOF_URL = "https://example.com/proof/"
PROOF_KEY = "22118e0d4acf97fb98ec2acf2454942bd54ce64057737651f4f914f2053cce59"
BY_ID = {vector["id"]: vector for vector in VECTORS}
# The key proof vectors in the file's order: one per step of the check that
# gives an outcome, and the writer vector last.
IDS = [
    "k-valid",
    "k-replay",
    "k-other-reader",
    "k-changed-url",
    "k-expired",
    "k-no-c",
    "k-two-c",
    "k-old-event",
    "k-get",
    "k-nip42",
    "k-bad-sig",
    "k-bad-header",
    "w-key-proof",
]
HEX_OF_16_BYTES = r"\A[0-9a-f]{32}\Z"
# How many live challenges the tests' reader holds; the core sets no cap.
LIVE_CHALLENGES_CAP = 1024


def challenge(item: JsonObject) -> keyproof.Challenge:
    return keyproof.Challenge(item["c"], item["url"], item["issued_at"])


def as_dict(found: keyproof.Challenge) -> JsonObject:
    return {"c": found.c, "url": found.url, "issued_at": found.issued_at}


def outcome_dict(found: keyproof.Outcome) -> JsonObject:
    return {"outcome": found.outcome, **({"key": found.key} if found.key else {})}


def run(vector: JsonObject) -> tuple[list[JsonObject], list[JsonObject]]:
    """Each outcome of a reader vector and the live challenges after its last request."""
    given = vector["input"]
    now = given["now"]
    held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
    for item in given["live"]:
        held.add(challenge(item), now)
    outcomes = [
        outcome_dict(
            keyproof.check(
                keyproof.ProofRequest(r["method"], r["url"], r["authorization"]), now, held
            )
        )
        for r in given["requests"]
    ]
    return outcomes, [as_dict(found) for found in held.live(now)]


def event_of(request: JsonObject) -> JsonObject:
    found: JsonObject = json.loads(base64.b64decode(request["authorization"].split(" ", 1)[1]))
    return found


def header(event: JsonObject, scheme: str = "Nostr") -> str:
    return f"{scheme} {base64.b64encode(json.dumps(event).encode()).decode()}"


class Vectors(unittest.TestCase):
    def test_the_file_holds_the_thirteen_vectors(self) -> None:
        self.assertEqual([vector["id"] for vector in VECTORS], IDS)

    def test_every_reader_vector(self) -> None:
        for vector in VECTORS:
            if vector["class"] != "reader":
                continue
            with self.subTest(vector["id"]):
                outcomes, live = run(vector)
                self.assertEqual(outcomes, vector["expected"]["outcomes"])
                self.assertEqual(live, vector["expected"]["live"])

    def test_every_outcome_is_one_of_six(self) -> None:
        for vector in VECTORS:
            for item in vector["expected"].get("outcomes", []):
                self.assertIn(item["outcome"], keyproof.OUTCOMES)

    def test_the_writer_vector_is_the_template(self) -> None:
        vector = BY_ID["w-key-proof"]
        template = keyproof.template(vector["input"]["url"])
        self.assertEqual(template.pop("created_at"), 0)
        self.assertEqual(template, vector["expected"]["event"])

    def test_the_valid_proof_was_signed_over_the_writer_template(self) -> None:
        # nak signed the k-valid proof from the same u and method.
        event = event_of(BY_ID["k-valid"]["input"]["requests"][0])
        expected = BY_ID["w-key-proof"]["expected"]["event"]
        self.assertEqual(
            {name: event[name] for name in ("kind", "tags", "content")},
            expected,
        )
        self.assertEqual(
            BY_ID["k-valid"]["input"]["live"][0]["url"], BY_ID["w-key-proof"]["input"]["url"]
        )

    def test_no_kind_is_registered_for_a_key_proof(self) -> None:
        # A key proof is never sent to a relay, so with every area module of
        # the core loaded, the event registry holds no kind for it.
        for kind in (patron_proof.PATRON_PROOF, deletion.DELETION, relays.RELAY_LIST):
            self.assertIsNotNone(events.registered(kind))
        self.assertIsNone(events.registered(keyproof.KIND))

    def test_a_proof_from_another_vector_is_still_valid_on_its_own_challenge(self) -> None:
        # The refusals come from their changed part, not from a broken proof.
        for name in ("k-other-reader", "k-expired"):
            with self.subTest(name):
                request = BY_ID[name]["input"]["requests"][0]
                self.assertEqual(
                    event_of(request), event_of(BY_ID["k-valid"]["input"]["requests"][0])
                )
        self.assertEqual(run(BY_ID["k-valid"])[0][0]["outcome"], keyproof.VALID)


class Concurrent(unittest.TestCase):
    """One proof sent many times at once is valid once."""

    THREADS = 16

    def test_only_one_of_many_concurrent_requests_is_valid(self) -> None:
        vector = BY_ID["k-valid"]
        now = vector["input"]["now"]
        given = vector["input"]["requests"][0]
        request = keyproof.ProofRequest(given["method"], given["url"], given["authorization"])
        for attempt in range(20):
            held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
            held.add(challenge(vector["input"]["live"][0]), now)
            start = threading.Barrier(self.THREADS)
            found: list[str] = []
            lock = threading.Lock()

            def send(
                held: keyproof.Challenges = held,
                start: threading.Barrier = start,
                found: list[str] = found,
                lock: threading.Lock = lock,
            ) -> None:
                start.wait()
                outcome = keyproof.check(request, now, held).outcome
                with lock:
                    found.append(outcome)

            threads = [threading.Thread(target=send) for _ in range(self.THREADS)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            with self.subTest(attempt=attempt):
                self.assertEqual(found.count(keyproof.VALID), 1)
                self.assertEqual(found.count(keyproof.NO_CHALLENGE), self.THREADS - 1)
                self.assertEqual(held.live(now), [])

    def test_two_threads_end_one_challenge_once(self) -> None:
        held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
        held.add(keyproof.Challenge("ab" * 16, "https://x.example/proof/?c=" + "ab" * 16, 0), 0)
        start = threading.Barrier(2)
        found: list[str] = []

        def end() -> None:
            start.wait()
            found.append(held.end("ab" * 16, "https://x.example/proof/?c=" + "ab" * 16, 1))

        threads = [threading.Thread(target=end) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(found), [keyproof.NO_CHALLENGE, keyproof.VALID])


class Challenges(unittest.TestCase):
    def test_a_challenge_is_16_random_bytes_in_hex(self) -> None:
        held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
        issued = [held.issue(lambda c: f"https://x.example/proof/?c={c}", 0) for _ in range(64)]
        for item in issued:
            self.assertRegex(item.c, HEX_OF_16_BYTES)
            self.assertEqual(item.url, f"https://x.example/proof/?c={item.c}")
        self.assertEqual(len({item.c for item in issued}), 64)

    def test_the_source_is_secrets(self) -> None:
        # A review check, held here as the module's imports and the call in issue().
        tree = ast.parse(Path(keyproof.__file__).read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        imported_from = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertIn("secrets", imported)
        self.assertNotIn("random", imported | imported_from)
        issue = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "issue"
        )
        calls = {ast.unparse(node.func) for node in ast.walk(issue) if isinstance(node, ast.Call)}
        self.assertIn("secrets.token_hex", calls)

    def test_a_challenge_lives_300_seconds(self) -> None:
        held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
        item = held.issue(lambda c: c, 1000)
        self.assertEqual(held.live(1299), [item])
        self.assertEqual(held.live(1300), [])

    def test_ended_unknown_and_expired_give_the_same_outcome(self) -> None:
        held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
        item = held.issue(lambda c: c, 0)
        self.assertEqual(held.end(item.c, item.url, 1), keyproof.VALID)
        self.assertEqual(held.end(item.c, item.url, 1), keyproof.NO_CHALLENGE)
        self.assertEqual(held.end("00" * 16, item.url, 1), keyproof.NO_CHALLENGE)
        late = held.issue(lambda c: c, 0)
        self.assertEqual(held.end(late.c, late.url, 300), keyproof.NO_CHALLENGE)

    def test_a_changed_url_leaves_the_challenge_live(self) -> None:
        held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
        item = held.issue(lambda c: f"u?c={c}", 0)
        self.assertEqual(held.end(item.c, "v?c=" + item.c, 1), keyproof.BAD_URL)
        self.assertEqual(held.live(1), [item])

    def test_past_the_cap_the_oldest_goes(self) -> None:
        held = keyproof.Challenges(3)
        issued = [held.issue(lambda c: c, at) for at in range(5)]
        self.assertEqual(held.live(5), issued[2:])

    def test_the_reader_names_the_cap_and_the_core_sets_none(self) -> None:
        # The live challenges are the reader's working state, so the reader
        # names their cap; the core holds the rule and no size of its own.
        self.assertEqual(keyproof.Challenges(LIVE_CHALLENGES_CAP).cap, LIVE_CHALLENGES_CAP)
        self.assertFalse(hasattr(keyproof, "MAX_LIVE"))
        with self.assertRaises(TypeError):
            keyproof.Challenges()  # type: ignore[call-arg]  # refused, as tested

    def test_the_lifetime_is_the_texts_and_no_reader_changes_it(self) -> None:
        with self.assertRaises(TypeError):
            keyproof.Challenges(3, lifetime=10)  # type: ignore[call-arg]  # refused, as tested


class ChallengeUrl(unittest.TestCase):
    def test_the_challenge_url_keeps_the_url_and_puts_c_last(self) -> None:
        found = keyproof.challenge_url(
            url="https://x.example/proof/", params=[("key", "npub1a")], c="ab" * 16
        )
        self.assertEqual(found, "https://x.example/proof/?key=npub1a&c=" + "ab" * 16)

    def test_challenges_in_reads_each_c_in_order(self) -> None:
        url = keyproof.challenge_url("https://x.example/proof/", [("key", "npub1a")], "ab" * 16)
        self.assertEqual(keyproof.challenges_in(url), ["ab" * 16])
        self.assertEqual(keyproof.challenges_in(url + "&c=cd"), ["ab" * 16, "cd"])
        self.assertEqual(keyproof.challenges_in("https://x.example/proof/?key=npub1a"), [])


class Decode(unittest.TestCase):
    def setUp(self) -> None:
        self.event = event_of(BY_ID["k-valid"]["input"]["requests"][0])

    def test_standard_base64_with_padding(self) -> None:
        self.assertEqual(keyproof.decode(header(self.event)), self.event)

    def test_without_padding_and_any_case_of_the_scheme(self) -> None:
        token = base64.b64encode(json.dumps(self.event).encode()).decode().rstrip("=")
        self.assertEqual(keyproof.decode(f"nostr {token}"), self.event)
        self.assertEqual(keyproof.decode(f"NOSTR  {token} "), self.event)

    def test_a_url_safe_token_does_not_decode(self) -> None:
        # NIP-98 defines standard base64 alone, so every reader refuses base64url.
        # Three ? at a multiple of three bytes encode as Pz8/, url-safe Pz8_.
        event = {**self.event, "content": "?" * 9}
        token = base64.urlsafe_b64encode(json.dumps(event).encode()).decode()
        self.assertRegex(token, "[-_]")
        self.assertIsNone(keyproof.decode(f"Nostr {token}"))

    def test_what_does_not_decode(self) -> None:
        for value in (
            None,
            "",
            "Nostr",
            "Bearer " + header(self.event).split(" ", 1)[1],
            "Nostr !!!!",
            "Nostr " + base64.b64encode(b"\xff\xfe").decode(),
            "Nostr " + base64.b64encode(b"[1, 2]").decode(),
            "Nostr " + base64.b64encode(b"[" * 5000).decode(),
            header({**self.event, "content": "x" * keyproof.MAX_AUTHORIZATION}),
        ):
            with self.subTest(value=(value or "")[:20]):
                self.assertIsNone(keyproof.decode(value))

    def test_a_request_with_no_header_is_bad_event(self) -> None:
        vector = BY_ID["k-valid"]
        url = vector["input"]["live"][0]["url"]
        held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
        held.add(challenge(vector["input"]["live"][0]), vector["input"]["now"])
        found = keyproof.check(
            keyproof.ProofRequest("POST", url, None), vector["input"]["now"], held
        )
        self.assertEqual(found, keyproof.Outcome(keyproof.BAD_EVENT))
        self.assertEqual(len(held.live(vector["input"]["now"])), 1)

    def test_created_at_60_seconds_away_either_side_is_in_the_window(self) -> None:
        vector = BY_ID["k-valid"]
        created = self.event["created_at"]
        given = vector["input"]["requests"][0]
        request = keyproof.ProofRequest(given["method"], given["url"], given["authorization"])
        for now, expected in (
            (created + 60, keyproof.VALID),
            (created - 60, keyproof.VALID),
            (created + 61, keyproof.BAD_TIME),
            (created - 61, keyproof.BAD_TIME),
        ):
            with self.subTest(now=now - created):
                held = keyproof.Challenges(LIVE_CHALLENGES_CAP)
                held.add(
                    keyproof.Challenge(vector["input"]["live"][0]["c"], given["url"], now), now
                )
                self.assertEqual(keyproof.check(request, now, held).outcome, expected)


class ProofOfKey(unittest.TestCase):
    KEY = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    URL = "https://x.example/proof/"

    def test_a_proof_over_another_url_names_the_url(self) -> None:
        event = {**proofs.proof_template(self.URL, "Mine."), "pubkey": self.KEY}
        self.assertIsNone(proofs.problem(event, self.URL, self.KEY))
        self.assertEqual(
            proofs.problem(event, self.URL + "x/", self.KEY), "the proof names another URL"
        )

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

    def test_the_recorded_proof_holds(self) -> None:
        text = json.dumps(PROOFS["proof"])
        found, problem = keyproof.check_proof(text, PROOF_URL, PROOF_KEY)
        self.assertIsNone(problem)
        assert found is not None
        self.assertEqual(found["content"], "This key is mine.")

    def test_base64url_carries_the_same_proof(self) -> None:
        raw = json.dumps(PROOFS["proof"]).encode()
        text = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        self.assertIsNone(keyproof.check_proof(text, PROOF_URL, PROOF_KEY)[1])

    def test_what_fails(self) -> None:
        cases = {
            "another key": (json.dumps(PROOFS["proof-by-another-key"]), PROOF_URL),
            "another URL": (json.dumps(PROOFS["proof"]), PROOF_URL + "x/"),
            "tampered": (json.dumps({**PROOFS["proof"], "content": "Other."}), PROOF_URL),
            "not json": ("%%%", PROOF_URL),
            "a list": ("[1]", PROOF_URL),
        }
        for name, (text, url) in cases.items():
            with self.subTest(name):
                found, problem = keyproof.check_proof(text, url, PROOF_KEY)
                self.assertIsNone(found)
                self.assertIsNotNone(problem)

    def test_the_template_names_the_url(self) -> None:
        template = keyproof.proof_template(PROOF_URL, "Mine.")
        self.assertEqual(template["tags"], [["u", PROOF_URL], ["method", "GET"]])
        self.assertEqual(template["kind"], 27235)


if __name__ == "__main__":
    unittest.main()
