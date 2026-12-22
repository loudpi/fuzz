"""The signature checks give the Python code's answer on every input, with
libsecp256k1 and without it."""

import hashlib
import unittest
from unittest import mock

from loudpi.fuzz import bip340
from loudpi.fuzz.model import curve, ecdsa
from loudpi.fuzz.model.curve import Curve

n, p = bip340.n, bip340.p


def digest(text: str) -> bytes:
    return hashlib.sha256(text.encode()).digest()


def signed(message: bytes, secret: int, nonce: int = 0x1234567890ABCDEF) -> tuple[int, int]:
    r = bip340.point_mul(bip340.G, nonce)
    assert r is not None
    s = pow(nonce, -1, n) * (int.from_bytes(message, "big") + r[0] % n * secret) % n
    return r[0] % n, s


def point(secret: int) -> bip340.Point:
    found = bip340.point_mul(bip340.G, secret)
    assert found is not None
    return found


def numbers(r: int, s: int) -> list[tuple[int, int]]:
    """A signature, its other s, and values at and past each bound."""
    edges = (0, 1, n - 1, n, n + 1, 2**256 - 1)
    near = [(r, s), (r, n - s), (r + 1, s), (r, s + 1), (s, r)]
    return near + [(e, s) for e in edges] + [(r, e) for e in edges]


class Native(unittest.TestCase):
    def setUp(self) -> None:
        self.assertIsNotNone(curve.DSA, "the tests need the fast extra")

    def test_ecdsa_verify_answers_as_the_python_code(self) -> None:
        for secret in (1, 2, 12345, n - 1):
            message = digest(str(secret))
            r, s = signed(message, secret)
            for key in (point(secret), point(secret + 1 if secret < n - 1 else 5)):
                for found in (message, digest("other"), bytes(32), b"\xff" * 32):
                    for one, two in numbers(r, s):
                        with self.subTest(secret=secret, r=one, s=two):
                            self.assertEqual(
                                Curve().verify(found, key, one, two),
                                ecdsa.verify(found, key, one, two),
                            )

    def test_recovery_answers_as_the_python_code(self) -> None:
        message = digest("recover")
        r, s = signed(message, 99)
        for one, two in [*numbers(r, s), (p - n - 1, s), (p - n + 1, s), (5, s)]:
            for recovery_id in (-1, 0, 1, 2, 3, 4):
                with self.subTest(r=one, s=two, recovery_id=recovery_id):
                    self.assertEqual(
                        Curve().recover(message, one, two, recovery_id),
                        ecdsa.recover(message, one, two, recovery_id),
                    )

    def test_schnorr_answers_as_the_python_code(self) -> None:
        message = digest("schnorr")
        key = point(7)[0].to_bytes(32, "big")
        cases = [
            (message, key, bytes(64)),
            (message, key, key + bytes(32)),
            (message, key, p.to_bytes(32, "big") + bytes(32)),
            (message, key, key + n.to_bytes(32, "big")),
            (message, p.to_bytes(32, "big"), bytes(64)),
            (message, (5).to_bytes(32, "big"), b"\x01" * 64),
            (b"short", key, b"\x01" * 64),
        ]
        for public, signature in ((key[:31], bytes(64)), (key, bytes(63))):
            with self.assertRaises(ValueError):
                Curve().schnorr(message, public, signature)
        # A signature that holds: s = k + e d for the even nonce point.
        secret = 7 if point(7)[1] % 2 == 0 else n - 7
        nonce = 11 if point(11)[1] % 2 == 0 else n - 11
        head = point(11)[0].to_bytes(32, "big")
        e = int.from_bytes(bip340.tagged_hash("BIP0340/challenge", head + key + message), "big")
        good = head + ((nonce + e % n * secret) % n).to_bytes(32, "big")
        self.assertTrue(bip340.schnorr_verify(message, key, good))
        cases += [(message, key, good), (digest("other"), key, good)]
        for found, public, signature in cases:
            with self.subTest(signature=signature.hex()[:16], key=public.hex()[:16]):
                self.assertEqual(
                    Curve().schnorr(found, public, signature),
                    bip340.schnorr_verify(found, public, signature),
                )


class Python(unittest.TestCase):
    def test_without_the_library_the_python_code_answers(self) -> None:
        message = digest("plain")
        r, s = signed(message, 3)
        with mock.patch.multiple(curve, DSA=None, RECOVERY=None, SSA=None):
            made = Curve()
            self.assertTrue(made.verify(message, point(3), r, s))
            self.assertTrue(made.verify(message, point(3), r, n - s))
            self.assertIn(
                point(3), [made.recover(message, r, s, recovery_id) for recovery_id in (0, 1)]
            )
        self.assertEqual(made.checks, 4)
