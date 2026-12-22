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


class Refused(unittest.TestCase):
    """What Bitcoin Core's EvalScript (src/script/interpreter.cpp, v29.0)
    refuses under the rules BIP-322 names, so a signature that needs it
    never counts."""

    def test_every_push_run_is_minimal(self) -> None:
        # MINIMALDATA: the shortest opcode that pushes the data.
        for name, code in {
            "1 to 16 has an opcode": bytes([1, 1]),
            "-1 has an opcode": bytes([1, 0x81]),
            "75 bytes or fewer are pushed by their count": bytes([script.OP_PUSHDATA1, 2]) + b"ab",
            "255 or fewer by OP_PUSHDATA1": bytes([script.OP_PUSHDATA2, 80, 0]) + b"a" * 80,
            "nothing by OP_0": bytes([script.OP_PUSHDATA1, 0, script.OP_NOT]),
        }.items():
            with self.subTest(name):
                self.assertFalse(ran(code, []))
                self.assertIsNone(script.pushes(code))
        self.assertTrue(ran(bytes([1, 17]), []))
        self.assertTrue(ran(bytes([script.OP_PUSHDATA1, 80]) + b"a" * 80, []))

    def test_a_push_in_a_branch_not_taken_may_be_longer_than_it_need_be(self) -> None:
        code = bytes([script.OP_0, script.OP_IF, 1, 1, script.OP_ENDIF, script.OP_1])
        self.assertTrue(ran(code, []))

    def test_a_disabled_opcode_fails_in_a_branch_not_taken_too(self) -> None:
        def untaken(opcode: int) -> bytes:
            return bytes([script.OP_0, script.OP_IF, opcode, script.OP_ENDIF, script.OP_1])

        for opcode in (0x7E, 0x81, 0x83, 0x8D, 0x95, 0x99, 0x65, 0x66):
            with self.subTest(opcode=hex(opcode)):
                self.assertFalse(ran(untaken(opcode), []))
        # OP_ADD is not checked here, and counts for nothing where it does not run.
        self.assertTrue(ran(untaken(0x93), []))
        # OP_CODESEPARATOR fails anywhere in a legacy script (CONST_SCRIPTCODE).
        self.assertFalse(ran(untaken(0xAB), [], witness=False))
        self.assertTrue(ran(untaken(0xAB), [], witness=True))

    def test_a_nop_left_for_upgrades_fails(self) -> None:
        # BIP-322's upgradeable rules: its result is inconclusive.
        for opcode in (0xB0, 0xB3, 0xB9):
            with self.subTest(opcode=hex(opcode)):
                self.assertFalse(ran(bytes([opcode, script.OP_1]), []))
        self.assertTrue(ran(bytes([script.OP_NOP, script.OP_1]), []))

    def test_the_keys_of_a_multisig_count_as_opcodes(self) -> None:
        def nops(count: int) -> bytes:
            nothing = bytes([script.OP_0, script.OP_0]) + bytes([33, *bytes([2] * 33)]) * 20
            return (
                bytes([script.OP_NOP] * count) + nothing + bytes([1, 20, script.OP_CHECKMULTISIG])
            )

        self.assertTrue(ran(nops(180), []))
        self.assertFalse(ran(nops(181), []))

    def test_an_element_holds_520_bytes_at_most(self) -> None:
        drop = bytes([script.OP_DROP, script.OP_1])
        self.assertTrue(ran(drop, [bytes(520)]))
        self.assertFalse(ran(drop, [bytes(521)]))
        pushed = bytes([script.OP_PUSHDATA2]) + (521).to_bytes(2, "little") + bytes(521)
        self.assertIsNone(script.pushes(pushed))

    def test_a_key_is_strictly_encoded_when_its_signature_is_empty(self) -> None:
        def unsigned(key: bytes) -> bytes:
            return bytes([len(key)]) + key + bytes([script.OP_CHECKSIG, script.OP_NOT])

        good, long = b"\x02" + bytes(32), b"\x04" + bytes(64)
        self.assertTrue(ran(unsigned(good), [b""]))
        self.assertTrue(ran(unsigned(long), [b""], witness=False))
        for key in (b"\x05" + bytes(32), b"\x04" + bytes(32), b"ab"):
            for witness in (True, False):
                with self.subTest(key=key[:2], witness=witness):
                    self.assertFalse(ran(unsigned(key), [b""], witness=witness))


class Multisig(unittest.TestCase):
    def test_a_key_past_the_last_signature_is_never_read(self) -> None:
        # Keys are read last first, so 1 of 2 holds by the second key alone.
        good = b"\x02" + bytes(32)

        def held(first: bytes, second: bytes) -> bool:
            keys = bytes([len(first)]) + first + bytes([len(second)]) + second
            code = bytes([script.OP_1]) + keys + bytes([script.OP_1 + 1, script.OP_CHECKMULTISIG])
            stack = [b"", b"signature"]
            by_good = script.run(
                code, stack, lambda _, key, __: key == good, witness=True, version=0
            )
            return script.clean(by_good)

        for bad in (b"\x05" + bytes(32), b"\x04" + bytes(64)):
            with self.subTest(bad=bad[:1]):
                self.assertTrue(held(bad, good))
                self.assertFalse(held(good, bad))


class Pushes(unittest.TestCase):
    def test_a_push_only_script_is_10000_bytes_at_most(self) -> None:
        push = bytes([script.OP_PUSHDATA1, 97]) + b"a" * 97  # 99 bytes
        rest = bytes([script.OP_0])
        self.assertIsNotNone(script.pushes(push * 101 + rest))
        self.assertIsNone(script.pushes(push * 101 + rest * 2))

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
