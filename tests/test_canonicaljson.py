"""RFC 8785 canonical JSON, loudpi.fuzz._canonicaljson.

The examples are the RFC's own: the member sort of 3.2.3, which orders by
UTF-16 code units, and the string escapes of 3.2.2.2. Characters past ASCII
are built with chr() so this file holds none.
"""

import unittest

from loudpi.fuzz import _canonicaljson as canonicaljson
from loudpi.fuzz.model.values import RefusedError

EURO, DALET, EMOJI = chr(0x20AC), chr(0xFB33), chr(0x1F600)
CONTROL, O_UMLAUT, LINE_SEPARATOR = chr(0x80), chr(0xF6), chr(0x2028)
BACKSLASH, QUOTE = chr(0x5C), chr(0x22)


class Dumps(unittest.TestCase):
    def test_members_sort_by_utf16_code_units(self) -> None:
        # RFC 8785 3.2.3: the emoji, a surrogate pair, sorts before U+FB33,
        # where code point order would put it last.
        value = {
            EURO: "Euro Sign",
            "CR": "Carriage Return",
            DALET: "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            EMOJI: "Emoji: Grinning Face",
            CONTROL: "Control",
            O_UMLAUT: "Latin Small Letter O With Diaeresis",
        }
        value["\r"] = value.pop("CR")
        written = canonicaljson.dumps(value).decode("utf-8")
        names = [BACKSLASH + "r", "1", CONTROL, O_UMLAUT, EURO, EMOJI, DALET]
        found = [written.index(QUOTE + name + QUOTE + ":") for name in names]
        self.assertEqual(found, sorted(found))
        self.assertLess(EMOJI.encode("utf-16-be"), DALET.encode("utf-16-be"))
        self.assertGreater(EMOJI, DALET)

    def test_strings_escape_only_the_quote_the_backslash_and_controls(self) -> None:
        # RFC 8785 3.2.2.2: euro, $, U+000F, newline, A, ', B, quote, two
        # backslashes, quote and slash.
        value = {"string": EURO + "$" + chr(0x0F) + "\nA'B" + QUOTE + BACKSLASH * 2 + QUOTE + "/"}
        wanted = (
            '{"string":"'
            + EURO
            + "$"
            + BACKSLASH
            + "u000f"
            + BACKSLASH
            + "nA'B"
            + BACKSLASH
            + QUOTE
            + BACKSLASH * 4
            + BACKSLASH
            + QUOTE
            + '/"}'
        )
        self.assertEqual(canonicaljson.dumps(value), wanted.encode("utf-8"))

    def test_short_escapes_and_lowercase_hex(self) -> None:
        text = "\b\t\n\f\r" + chr(0) + chr(0x1F) + chr(0x7F) + LINE_SEPARATOR
        wanted = '"' + "".join(BACKSLASH + c for c in "btnfr") + BACKSLASH + "u0000"
        wanted += BACKSLASH + "u001f" + chr(0x7F) + LINE_SEPARATOR + '"'
        self.assertEqual(canonicaljson.dumps(text), wanted.encode("utf-8"))

    def test_literals_integers_lists_and_nesting(self) -> None:
        value = {"b": [None, True, False, 0, -1, 2**53 - 1], "a": {"z": 1, "y": (2, "x")}}
        self.assertEqual(
            canonicaljson.dumps(value),
            b'{"a":{"y":[2,"x"],"z":1},"b":[null,true,false,0,-1,9007199254740991]}',
        )

    def test_an_integer_beyond_two_to_the_53_is_refused(self) -> None:
        for value in (2**53, -(2**53)):
            with self.subTest(value), self.assertRaises(ValueError):
                canonicaljson.dumps(value)

    def test_a_float_and_other_types_are_refused(self) -> None:
        for value in (1.5, {1: "one"}, b"bytes", {"a"}):
            with self.subTest(value), self.assertRaises(RefusedError):
                canonicaljson.dumps(value)

    def test_a_lone_surrogate_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            canonicaljson.dumps(chr(0xD800))


if __name__ == "__main__":
    unittest.main()
