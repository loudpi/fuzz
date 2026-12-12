"""The script interpreter BIP-322's P2SH and P2WSH spends run in. Its
signature checks run on BIP-322's own vectors and the text's (test_bip322,
test_model); here, scripts that check no signature."""

import unittest

from loudpi.fuzz import wire
from loudpi.fuzz.model import script


def never(signature: bytes, key: bytes, script_code: bytes) -> bool:
    raise AssertionError("no signature is checked in these scripts")


def ran(code: bytes, stack: list[bytes], *, witness: bool = True, version: int = 0) -> bool:
    return script.clean(script.run(code, stack, never, witness=witness, version=version))


class Numbers(unittest.TestCase):
    def test_numbers_round_trip_in_their_minimal_encoding(self) -> None:
        for value in (0, 1, -1, 16, 127, 128, -128, 255, 256, 2**31 - 1):
            with self.subTest(value=value):
                self.assertEqual(script.read_number(script.number(value), 5), value)

    def test_a_number_not_minimal_is_refused(self) -> None:
        for data in (b"\x00", b"\x01\x00", b"\x80"):
            with self.subTest(data=data), self.assertRaises(script.Fail):
                script.read_number(data)

    def test_negative_zero_is_false(self) -> None:
        self.assertFalse(script.true(b"\x00\x80"))
        self.assertTrue(script.true(b"\x00\x01"))


class Runs(unittest.TestCase):
    def test_a_hash_lock_holds_for_its_preimage_alone(self) -> None:
        lock = bytes([script.OP_HASH160, 20]) + wire.hash160(b"secret") + bytes([script.OP_EQUAL])
        self.assertTrue(ran(lock, [b"secret"]))
        self.assertFalse(ran(lock, [b"other"]))

    def test_cleanstack_wants_one_true_element(self) -> None:
        self.assertTrue(ran(bytes([script.OP_1]), []))
        self.assertFalse(ran(bytes([script.OP_1, script.OP_1]), []))
        self.assertFalse(ran(bytes([script.OP_0]), []))

    def test_branches_follow_minimalif_in_a_witness_script(self) -> None:
        branch = bytes([script.OP_IF, script.OP_1, script.OP_ELSE, script.OP_0, script.OP_ENDIF])
        self.assertTrue(ran(branch, [b"\x01"]))
        self.assertFalse(ran(branch, [b""]))
        self.assertFalse(ran(branch, [b"\x02"]))
        self.assertTrue(ran(branch, [b"\x02"], witness=False))

    def test_an_open_branch_fails(self) -> None:
        self.assertFalse(ran(bytes([script.OP_1, script.OP_IF, script.OP_1]), []))

    def test_time_locks_hold_at_time_0_and_age_0_alone(self) -> None:
        cltv = bytes([script.OP_CHECKLOCKTIMEVERIFY, script.OP_DROP, script.OP_1])
        self.assertTrue(ran(cltv, [b""]))
        self.assertFalse(ran(cltv, [script.number(1)]))
        csv = bytes([script.OP_CHECKSEQUENCEVERIFY, script.OP_DROP, script.OP_1])
        self.assertTrue(ran(csv, [b""], version=2))
        self.assertFalse(ran(csv, [b""], version=0))
        self.assertFalse(ran(csv, [script.number(1)], version=2))
        self.assertTrue(ran(csv, [script.number(1 << 31)], version=0))

    def test_an_opcode_not_checked_fails(self) -> None:
        self.assertFalse(ran(bytes([script.OP_1, 0x93]), []))  # OP_ADD

    def test_op_return_fails(self) -> None:
        self.assertFalse(ran(bytes([script.OP_1, script.OP_RETURN]), []))

    def test_multisig_takes_an_empty_dummy_alone(self) -> None:
        # 0 of 0 keys: no signature is checked, and only the dummy is read.
        nothing = bytes([script.OP_0, script.OP_0, script.OP_CHECKMULTISIG])
        self.assertTrue(ran(nothing, [b""]))
        self.assertFalse(ran(nothing, [b"\x01"]))


class Pushes(unittest.TestCase):
    def test_a_push_only_script_gives_its_data(self) -> None:
        self.assertEqual(
            script.pushes(bytes([2]) + b"ab" + bytes([script.OP_0, script.OP_1])),
            [b"ab", b"", b"\x01"],
        )

    def test_any_other_opcode_is_no_push_only_script(self) -> None:
        self.assertIsNone(script.pushes(bytes([script.OP_DUP])))
        self.assertIsNone(script.pushes(bytes([5]) + b"ab"))


if __name__ == "__main__":
    unittest.main()
