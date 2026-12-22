"""BIP-340 verification against the official vectors and events signed by nak.

fixtures/bip340/vectors.csv is bip-0340/test-vectors.csv from bitcoin/bips commit
f98774a68c23269d9bfa78c8d9c4671ebf4ceb69, BSD-2-Clause, with the secret key and
aux_rand columns removed. fixtures/bip340/nak_events.jsonl holds events signed by
nak 0.21.2 with a throwaway key that was never written down.
"""

import csv
import hashlib
import json
import time
import unittest
from pathlib import Path
from random import Random
from unittest import mock

from loudpi.fuzz import bip340
from loudpi.fuzz.events.nip01 import JsonObject

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "bip340"


def vectors() -> list[JsonObject]:
    with open(FIXTURES / "vectors.csv", newline="") as f:
        return list(csv.DictReader(f))


def events() -> list[JsonObject]:
    lines = (FIXTURES / "nak_events.jsonl").read_text().splitlines()
    return [json.loads(line) for line in lines if line]


def verify(row: JsonObject) -> bool:
    return bip340.schnorr_verify(
        bytes.fromhex(row["message"]),
        bytes.fromhex(row["public key"]),
        bytes.fromhex(row["signature"]),
    )


def flip(hex_string: str, index: int) -> str:
    """hex_string with the low bit of one byte flipped."""
    data = bytearray(bytes.fromhex(hex_string))
    data[index] ^= 1
    return data.hex()


class Vectors(unittest.TestCase):
    def test_fixture_holds_19_vectors_and_no_secret(self) -> None:
        rows = vectors()
        self.assertEqual(len(rows), 19)
        self.assertEqual(
            list(rows[0]),
            ["index", "public key", "message", "signature", "verification result", "comment"],
        )

    def test_every_vector(self) -> None:
        for row in vectors():
            with self.subTest(index=row["index"], comment=row["comment"]):
                self.assertEqual(verify(row), row["verification result"] == "TRUE")

    def test_one_verify_takes_under_20_ms_of_cpu(self) -> None:
        # CPU time, not wall time, which a busy machine slows.
        row = vectors()[1]
        times = []
        for _ in range(10):
            start = time.process_time()
            self.assertTrue(verify(row))
            times.append(time.process_time() - start)
        self.assertLess(sorted(times)[len(times) // 2], 0.020)


class Events(unittest.TestCase):
    def test_nak_signatures_verify(self) -> None:
        for event in events():
            with self.subTest(kind=event["kind"]):
                ok = bip340.schnorr_verify(
                    bytes.fromhex(event["id"]),
                    bytes.fromhex(event["pubkey"]),
                    bytes.fromhex(event["sig"]),
                )
                self.assertTrue(ok)

    def test_a_changed_id_fails(self) -> None:
        event = events()[0]
        ok = bip340.schnorr_verify(
            bytes.fromhex(flip(event["id"], 0)),
            bytes.fromhex(event["pubkey"]),
            bytes.fromhex(event["sig"]),
        )
        self.assertFalse(ok)

    def test_a_changed_signature_fails(self) -> None:
        event = events()[0]
        for index in (0, 63):
            with self.subTest(byte=index):
                ok = bip340.schnorr_verify(
                    bytes.fromhex(event["id"]),
                    bytes.fromhex(event["pubkey"]),
                    bytes.fromhex(flip(event["sig"], index)),
                )
                self.assertFalse(ok)

    def test_another_key_fails(self) -> None:
        first, second = events()[0], vectors()[1]
        ok = bip340.schnorr_verify(
            bytes.fromhex(first["id"]),
            bytes.fromhex(second["public key"]),
            bytes.fromhex(first["sig"]),
        )
        self.assertFalse(ok)


class Sizes(unittest.TestCase):
    def test_rejects_a_short_key(self) -> None:
        row = vectors()[1]
        with self.assertRaises(ValueError):
            bip340.schnorr_verify(
                bytes.fromhex(row["message"]),
                bytes.fromhex(row["public key"])[:31],
                bytes.fromhex(row["signature"]),
            )

    def test_rejects_a_short_signature(self) -> None:
        row = vectors()[1]
        with self.assertRaises(ValueError):
            bip340.schnorr_verify(
                bytes.fromhex(row["message"]),
                bytes.fromhex(row["public key"]),
                bytes.fromhex(row["signature"])[:63],
            )


class Curve(unittest.TestCase):
    def test_lift_x_of_the_generator(self) -> None:
        self.assertEqual(bip340.lift_x(bip340.G[0]), bip340.G)

    def test_lift_x_returns_the_even_y(self) -> None:
        for row in vectors()[:4]:
            point = bip340.lift_x(int(row["public key"], 16))
            assert point is not None
            self.assertEqual(point[1] % 2, 0)

    def test_lift_x_rejects_off_curve_and_out_of_field(self) -> None:
        self.assertIsNone(bip340.lift_x(int(vectors()[5]["public key"], 16)))
        self.assertIsNone(bip340.lift_x(bip340.p))
        self.assertIsNone(bip340.lift_x(int(vectors()[14]["public key"], 16)))

    def test_point_mul_matches_point_add(self) -> None:
        double = bip340.point_add(bip340.G, bip340.G)
        triple = bip340.point_add(double, bip340.G)
        self.assertEqual(bip340.point_mul(bip340.G, 2), double)
        self.assertEqual(bip340.point_mul(bip340.G, 3), triple)

    def test_point_mul_add_is_two_point_muls_added(self) -> None:
        G, n = bip340.G, bip340.n
        opposite = (G[0], bip340.p - G[1])
        random = Random(340)
        edges = (0, 1, 2, 15, 16, 17, 31, 32, n - 1, n, 2**256 - 1)
        cases = [(Q, a, b) for Q in (G, opposite, None) for a in edges for b in (0, 1, n - 1)]
        for _ in range(20):
            Q = bip340.point_mul(G, random.randrange(1, n))
            cases.append((Q, random.randrange(n), random.randrange(n)))
        for Q, a, b in cases:
            with self.subTest(Q=Q, a=a, b=b):
                self.assertEqual(
                    bip340.point_mul_add(G, a, Q, b),
                    bip340.point_add(bip340.point_mul(G, a), bip340.point_mul(Q, b)),
                )

    def test_naf_digits_sum_to_the_number(self) -> None:
        for k in (*range(200), bip340.n - 1, 2**256 - 1):
            with self.subTest(k=k):
                digits = bip340.naf_digits(k)
                self.assertEqual(sum(d * 2**i for i, d in enumerate(digits)), k)
                self.assertTrue(all(d == 0 or (d % 2 and abs(d) < 16) for d in digits))

    def test_order_times_g_is_infinity(self) -> None:
        self.assertIsNone(bip340.point_mul(bip340.G, bip340.n))
        self.assertEqual(bip340.point_mul(bip340.G, bip340.n + 1), bip340.G)

    def test_point_plus_its_negation_is_infinity(self) -> None:
        negation = (bip340.G[0], bip340.p - bip340.G[1])
        self.assertIsNone(bip340.point_add(bip340.G, negation))

    def test_tagged_hash(self) -> None:
        # sha256 of the tag hash twice, then the message
        tag = hashlib.sha256(b"BIP0340/challenge").digest()
        expected = hashlib.sha256(tag + tag + b"msg").digest()
        self.assertEqual(bip340.tagged_hash("BIP0340/challenge", b"msg"), expected)


class Lifted(unittest.TestCase):
    """A program asks about the same public keys again and again."""

    def test_a_key_lifted_again_costs_no_square_root(self) -> None:
        bip340.lift_x(bip340.G[0])
        with mock.patch.object(bip340, "pow", side_effect=AssertionError, create=True):
            self.assertEqual(bip340.lift_x(bip340.G[0]), bip340.G)

    def test_the_answers_kept_are_bounded(self) -> None:
        for x in range(bip340.LIFTED + 10):
            bip340.lift_x(x)
        self.assertEqual(bip340._lift_x.cache_info().currsize, bip340.LIFTED)


class NoSigning(unittest.TestCase):
    """loudpi-fuzz holds no keys: the module keeps only verification."""

    def test_no_sign_or_key_generation(self) -> None:
        self.assertFalse(hasattr(bip340, "schnorr_sign"))
        self.assertFalse(hasattr(bip340, "pubkey_gen"))

    def test_no_name_mentions_a_secret(self) -> None:
        names = [n for n in dir(bip340) if not n.startswith("__")]
        for word in ("sign", "seckey", "secret", "nonce", "aux"):
            self.assertEqual([n for n in names if word in n.lower()], [], word)

    def test_header_names_the_commit_and_license(self) -> None:
        doc = bip340.__doc__ or ""
        self.assertIn("bitcoin/bips", doc)
        self.assertIn("f98774a68c23269d9bfa78c8d9c4671ebf4ceb69", doc)
        self.assertIn("BSD-2-Clause", doc)


if __name__ == "__main__":
    unittest.main()
