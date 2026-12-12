import re
import unittest
from pathlib import Path

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz.bitcoin import TxOutput

# The console script uv installs beside the interpreter.

# The x coordinate of the secp256k1 generator, a valid x-only key.
G = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def invalid_key() -> str:
    """The smallest x for which no point exists on the curve."""
    x = 1
    while fuzz.is_x_only_key(x.to_bytes(32, "big")):
        x += 1
    return x.to_bytes(32, "big").hex()


def tx(*scripts: str) -> tuple[TxOutput, ...]:
    """The outputs of a transaction paying scripts, with no sats on any."""
    return tuple(TxOutput(script, None, 0) for script in scripts)


class Encode(unittest.TestCase):
    def test_script_is_38_bytes_with_the_fuzz_prefix(self) -> None:
        script = fuzz.encode(G)
        self.assertEqual(len(bytes.fromhex(script)), 38)
        self.assertEqual(script[:12], "6a2446555a5a")
        self.assertEqual(script[12:], G)

    def test_script_is_lowercase(self) -> None:
        self.assertEqual(fuzz.encode(G.upper()), fuzz.encode(G))

    def test_rejects_a_key_off_the_curve(self) -> None:
        with self.assertRaises(ValueError):
            fuzz.encode(invalid_key())

    def test_rejects_a_key_of_the_wrong_size(self) -> None:
        with self.assertRaises(ValueError):
            fuzz.encode(G[:-2])


class Decode(unittest.TestCase):
    def test_round_trip(self) -> None:
        self.assertEqual(fuzz.decode(fuzz.encode(G)), G)

    def test_rejects_wrong_length(self) -> None:
        self.assertIsNone(fuzz.decode(fuzz.encode(G) + "00"))

    def test_rejects_wrong_opcode(self) -> None:
        self.assertIsNone(fuzz.decode("6b" + fuzz.encode(G)[2:]))

    def test_rejects_wrong_push_size(self) -> None:
        self.assertIsNone(fuzz.decode("6a23" + fuzz.encode(G)[4:]))

    def test_rejects_wrong_prefix(self) -> None:
        self.assertIsNone(fuzz.decode("6a24" + b"FUZY".hex() + G))

    def test_rejects_a_key_off_the_curve(self) -> None:
        self.assertIsNone(fuzz.decode("6a2446555a5a" + invalid_key()))

    def test_rejects_non_hex(self) -> None:
        self.assertIsNone(fuzz.decode("not hex"))


class Patron(unittest.TestCase):
    PAY = "0014" + "11" * 20  # a P2WPKH output to the publisher

    def test_one_fuzz_output_names_the_patron(self) -> None:
        self.assertEqual(fuzz.patron(tx(self.PAY, fuzz.encode(G))), G)

    def test_no_fuzz_output_has_no_patron(self) -> None:
        self.assertIsNone(fuzz.patron(tx(self.PAY)))

    def test_a_second_fuzz_output_voids_the_attribution(self) -> None:
        self.assertIsNone(fuzz.patron(tx(self.PAY, fuzz.encode(G), fuzz.encode(G))))

    def test_other_op_returns_do_not_count(self) -> None:
        other = "6a0b" + b"hello world".hex()
        self.assertEqual(fuzz.patron(tx(self.PAY, other, fuzz.encode(G))), G)

    def test_the_value_of_the_fuzz_output_is_ignored(self) -> None:
        # Decoder rule 5: a wallet may put sats on the OP_RETURN output.
        for value in (0, 546, 10_000):
            with self.subTest(value=value):
                valued = (TxOutput(self.PAY, None, 1000), TxOutput(fuzz.encode(G), None, value))
                self.assertEqual(fuzz.patron(valued), G)

    def test_an_off_curve_fuzz_output_does_not_void_a_valid_one(self) -> None:
        off_curve = "6a2446555a5a" + invalid_key()
        self.assertEqual(fuzz.patron(tx(self.PAY, fuzz.encode(G), off_curve)), G)
        self.assertEqual(fuzz.patron(tx(self.PAY, off_curve, fuzz.encode(G))), G)


class Verdict(unittest.TestCase):
    PAY = "0014" + "11" * 20

    def outcomes(self, *scripts: str) -> list[tuple[str, int]]:
        return [(o.outcome, o.rule) for o in fuzz.verdict(tx(*scripts)).outputs]

    def test_one_script_names_the_patron_by_rule_3(self) -> None:
        found = fuzz.verdict(tx(self.PAY, fuzz.encode(G)))
        self.assertEqual((found.patron, found.rule), (G, 3))
        self.assertEqual(self.outcomes(self.PAY, fuzz.encode(G)), [("plain", 1), ("fuzz", 3)])
        self.assertEqual(found.outputs[1].key, G)

    def test_two_scripts_void_the_attribution_by_rule_3(self) -> None:
        found = fuzz.verdict(tx(self.PAY, fuzz.encode(G), fuzz.encode(G)))
        self.assertEqual((found.patron, found.rule), (None, 3))
        self.assertEqual([o.outcome for o in found.outputs], ["plain", "void", "void"])

    def test_an_off_curve_key_alone_is_decided_by_rule_2(self) -> None:
        off = "6a2446555a5a" + invalid_key()
        found = fuzz.verdict(tx(self.PAY, off))
        self.assertEqual((found.patron, found.rule), (None, 2))
        self.assertEqual(found.outputs[1].outcome, "off-curve")
        self.assertEqual(found.outputs[1].key, invalid_key())

    def test_a_push_of_37_is_a_near_miss_by_rule_1(self) -> None:
        script = "6a25" + fuzz.payload(G) + "00"
        found = fuzz.verdict(tx(self.PAY, script))
        self.assertEqual((found.patron, found.rule), (None, 1))
        self.assertEqual(found.outputs[1].outcome, "near-miss")

    def test_an_uppercase_memo_written_as_text_is_a_near_miss(self) -> None:
        text = fuzz.payload(G).upper().encode().hex()
        found = fuzz.verdict(tx(self.PAY, "6a48" + text))
        self.assertEqual(
            (found.patron, found.rule, found.outputs[1].outcome), (None, 1, "near-miss")
        )

    def test_a_foreign_op_return_is_ignored_by_rule_4(self) -> None:
        other = "6a0b" + b"hello world".hex()
        found = fuzz.verdict(tx(self.PAY, other, fuzz.encode(G)))
        self.assertEqual(found.patron, G)
        self.assertEqual(found.outputs[1].outcome, "other-op-return")
        self.assertEqual(found.outputs[1].rule, 4)

    def test_a_valued_fuzz_output_is_decided_by_rule_5(self) -> None:
        valued = (TxOutput(self.PAY, None, 1000), TxOutput(fuzz.encode(G), None, 546))
        found = fuzz.verdict(valued)
        self.assertEqual((found.patron, found.rule), (G, 5))
        self.assertEqual((found.outputs[1].outcome, found.outputs[1].rule), ("fuzz", 5))

    def test_no_output_has_no_patron_by_rule_3(self) -> None:
        self.assertEqual(fuzz.verdict(()), fuzz.Verdict(None, 3, ()))
        self.assertEqual(fuzz.verdict(tx(self.PAY)).rule, 3)

    def test_patron_is_the_verdicts_patron(self) -> None:
        for scripts in ((self.PAY,), (fuzz.encode(G),), (fuzz.encode(G), fuzz.encode(G))):
            self.assertEqual(fuzz.patron(tx(*scripts)), fuzz.verdict(tx(*scripts)).patron)

    def test_a_script_that_is_not_hex_is_plain(self) -> None:
        self.assertEqual(fuzz.verdict(tx("zz")).outputs[0].outcome, "plain")


class CheckMemo(unittest.TestCase):
    def test_the_payload_passes_and_gives_the_key(self) -> None:
        self.assertEqual(fuzz.check_memo(fuzz.payload(G)), G)

    def test_uppercase_is_refused(self) -> None:
        for memo in (fuzz.payload(G).upper(), "46555A5A" + G, "46555a5a" + G.upper()):
            with self.subTest(memo=memo), self.assertRaises(ValueError):
                fuzz.check_memo(memo)

    def test_off_curve_wrong_size_and_other_prefixes_are_refused(self) -> None:
        for memo in (
            "46555a5a" + invalid_key(),
            fuzz.payload(G)[:-2],
            fuzz.payload(G) + "00",
            "46555a5b" + G,
            " " + fuzz.payload(G),
            None,
        ):
            with self.subTest(memo=memo), self.assertRaises(ValueError):
                fuzz.check_memo(memo)


class Kinds(unittest.TestCase):
    def test_fuzz_owns_its_kinds_and_mark(self) -> None:
        self.assertEqual(sorted(fuzz.KINDS), [3740, 39740, 39741])
        self.assertEqual(fuzz.ADDRESS_KIND, 3740)
        self.assertEqual(fuzz.PATRON_PROOF_KIND, 39740)
        self.assertEqual(fuzz.FUZZ_KINDS, (3740, 39741, 39740))
        self.assertEqual(fuzz.PUBLICATION_KIND, 39741)
        self.assertEqual((fuzz.MARK, fuzz.MARK_STATUS), ("III", "draft"))
        self.assertEqual((fuzz.PAYLOAD_SIZE, fuzz.SCRIPT_SIZE), (36, 38))

    def test_mark_iii_is_fuzz_3_0_0(self) -> None:
        self.assertEqual(fuzz.VERSION, "3.0.0")

    def test_each_kind_number_is_written_in_fuzz_alone(self) -> None:
        # Every other module reads the kinds by name from _fuzz.py.
        src = Path(fuzz.__file__).parent
        allowed = {src / "_fuzz.py"}
        number = re.compile(r"(?<![0-9])(?:39741|39740|3740)(?![0-9])")
        found = []
        for path in sorted(src.rglob("*")):
            if path in allowed or not path.is_file():
                continue
            if path.suffix == ".pyc":
                continue
            for line, text in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                if number.search(text):
                    found.append(f"{path.relative_to(src)}:{line}")
        self.assertEqual(found, [])


class Payload(unittest.TestCase):
    def test_payload_is_72_lowercase_hex_characters_with_the_fuzz_prefix(self) -> None:
        payload = fuzz.payload(G.upper())
        self.assertRegex(payload, r"^[0-9a-f]{72}$")
        self.assertTrue(payload.startswith("46555a5a"))
        self.assertEqual(payload, "46555a5a" + G)

    def test_script_is_the_push_of_the_payload(self) -> None:
        self.assertEqual(fuzz.encode(G), "6a24" + fuzz.payload(G))

    def test_rejects_a_key_off_the_curve(self) -> None:
        with self.assertRaises(ValueError):
            fuzz.payload(invalid_key())


class IsXOnlyKey(unittest.TestCase):
    def test_rejects_x_at_or_above_the_field_prime(self) -> None:
        p = 2**256 - 2**32 - 977
        self.assertFalse(fuzz.is_x_only_key(p.to_bytes(32, "big")))
        self.assertFalse(fuzz.is_x_only_key(b"\xff" * 32))

    def test_rejects_the_wrong_size(self) -> None:
        self.assertFalse(fuzz.is_x_only_key(bytes.fromhex(G)[:-1]))
        self.assertFalse(fuzz.is_x_only_key(bytes.fromhex(G) + b"\x00"))


if __name__ == "__main__":
    unittest.main()
