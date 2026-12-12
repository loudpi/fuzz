"""NIP-03 proofs of publication event ids against recorded regtest headers.

fixtures/timestamps holds kind 1040 events whose .ots content was stamped on
regtest, variants of them that fork, pend, stamp another digest, use an
unknown operation or name the wrong height, and the Esplora answers for each
attested height. Expected values come from those files.
"""

import base64
import json
import unittest
from pathlib import Path

from loudpi.fuzz import _timestamps as timestamps

FOLDER = Path(__file__).resolve().parent.parent / "fixtures" / "timestamps"
EVENTS = json.loads((FOLDER / "events.json").read_text(encoding="utf-8"))
HEIGHTS = json.loads((FOLDER / "index.json").read_text(encoding="utf-8"))["heights"]


def headers() -> dict[int, tuple[str, str]]:
    """Height to (block hash, header hex), as a reader reads them from Esplora."""
    found = {}
    for path in sorted((FOLDER / "esplora").glob("block-height-*.txt")):
        height = int(path.stem.removeprefix("block-height-"))
        header = (FOLDER / "esplora" / f"header-{height}.txt").read_text().strip()
        found[height] = (path.read_text().strip(), header)
    return found


def proof_of(name: str) -> bytes:
    return base64.b64decode(EVENTS[name]["content"])


def target(name: str) -> str:
    return str(next(tag[1] for tag in EVENTS[name]["tags"] if tag[0] == "e"))


class Parse(unittest.TestCase):
    def test_the_proof_replays_to_one_bitcoin_attestation(self) -> None:
        proof = timestamps.parse(proof_of("A.timestamp"))
        self.assertEqual(proof.digest.hex(), EVENTS["A.publication"]["id"])
        self.assertEqual(proof.heights, (HEIGHTS["stamped"],))
        self.assertEqual(len(proof.attestations), 1)
        self.assertTrue(proof.attestations[0].bitcoin)
        self.assertEqual(len(proof.attestations[0].message), 32)

    def test_a_fork_reads_every_branch_and_the_pending_one_attests_nothing(self) -> None:
        proof = timestamps.parse(proof_of("forked-stamp"))
        self.assertEqual(len(proof.attestations), 2)
        pending = [item for item in proof.attestations if not item.bitcoin]
        self.assertEqual(pending[0].tag, timestamps.PENDING)
        self.assertIsNone(pending[0].height)
        self.assertEqual(proof.heights, (HEIGHTS["stamped"],))

    def test_an_unknown_operation_fails_the_whole_proof(self) -> None:
        with self.assertRaises(timestamps.ProofError) as caught:
            timestamps.parse(proof_of("unknown-op-stamp"))
        self.assertIn("0x02", str(caught.exception))

    def test_bytes_that_are_not_a_proof(self) -> None:
        good = proof_of("A.timestamp")
        cases = {
            "not an .ots file": b"\x00Not" + good[4:],
            "ends early": good[:-3],
            "bytes follow": good + b"\x00",
            "not sha256": good[:32] + b"\x02" + good[33:],
        }
        for reason, data in cases.items():
            with self.subTest(reason), self.assertRaises(timestamps.ProofError):
                timestamps.parse(data)

    def test_read_checks_the_digest_and_the_attestation(self) -> None:
        publication_id = EVENTS["A.publication"]["id"]
        self.assertEqual(
            timestamps.read(EVENTS["A.timestamp"]["content"], publication_id).heights,
            (HEIGHTS["stamped"],),
        )
        with self.assertRaisesRegex(timestamps.ProofError, "another digest"):
            timestamps.read(EVENTS["digest-stamp"]["content"], publication_id)
        with self.assertRaisesRegex(timestamps.ProofError, "no Bitcoin attestation"):
            timestamps.read(EVENTS["pending-stamp"]["content"], publication_id)
        with self.assertRaisesRegex(timestamps.ProofError, "not base64"):
            timestamps.read("not base64 !", publication_id)


class Check(unittest.TestCase):
    def test_the_proof_holds_in_its_block(self) -> None:
        proof = timestamps.parse(proof_of("A.timestamp"))
        stamp, problem = timestamps.check(proof, EVENTS["A.publication"]["id"], headers())
        self.assertIsNone(problem)
        assert stamp is not None
        self.assertEqual(stamp.height, HEIGHTS["stamped"])
        self.assertEqual(stamp.block_hash, headers()[HEIGHTS["stamped"]][0])

    def test_each_recorded_header_hashes_to_its_block(self) -> None:
        for height, (block, header) in headers().items():
            with self.subTest(height=height):
                self.assertEqual(timestamps.block_hash(bytes.fromhex(header)), block)

    def test_the_wrong_height_finds_no_merkle_root(self) -> None:
        proof = timestamps.parse(proof_of("wrong-height-stamp"))
        self.assertEqual(proof.heights, (HEIGHTS["stamped"] - 1,))
        stamp, problem = timestamps.check(proof, target("wrong-height-stamp"), headers())
        self.assertIsNone(stamp)
        self.assertIn("no attested block header holds", str(problem))

    def test_a_header_that_is_not_the_block_fails_closed(self) -> None:
        proof = timestamps.parse(proof_of("A.timestamp"))
        block, header = headers()[HEIGHTS["stamped"]]
        other_block, _ = headers()[HEIGHTS["other"]]
        for swapped in (
            {HEIGHTS["stamped"]: (other_block, header)},
            {HEIGHTS["stamped"]: (block, "00")},
        ):
            with self.subTest(swapped=swapped):
                stamp, _ = timestamps.check(proof, EVENTS["A.publication"]["id"], swapped)
                self.assertIsNone(stamp)

    def test_an_unread_height_says_so(self) -> None:
        proof = timestamps.parse(proof_of("A.timestamp"))
        stamp, problem = timestamps.check(proof, EVENTS["A.publication"]["id"], {})
        self.assertIsNone(stamp)
        self.assertIn("was not read", str(problem))

    def test_another_event_id_holds_nothing(self) -> None:
        proof = timestamps.parse(proof_of("A.timestamp"))
        stamp, problem = timestamps.check(proof, EVENTS["B.publication"]["id"], headers())
        self.assertIsNone(stamp)
        self.assertIn("another digest", str(problem))


if __name__ == "__main__":
    unittest.main()
