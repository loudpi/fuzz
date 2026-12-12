"""The model's values that say which Bitcoin network a Fuzz client reads,
and which strings name a Bitcoin address on it (Definitions And Test Vectors,
Bitcoin address), and whether bytes offered for a file's hash are the file
(Definitions And Test Vectors, File)."""

import unittest
from typing import get_args

from loudpi.fuzz.model import values
from loudpi.fuzz.model.values import RefusedError


class BitcoinNetworks(unittest.TestCase):
    def test_each_network_is_named_as_bitcoin_core_names_its_chain(self) -> None:
        for name in ("main", "testnet4", "signet", "regtest"):
            with self.subTest(name=name):
                self.assertEqual(values.bitcoin_network(name), name)

    def test_any_other_name_is_refused(self) -> None:
        # test is Bitcoin Core's name for testnet3, which a Fuzz client does not read.
        for name in ("test", "testnet", "testnet3", "mainnet", "bitcoin", "Main", " main", ""):
            with self.subTest(name=name), self.assertRaises(RefusedError):
                values.bitcoin_network(name)

    def test_the_parser_admits_what_the_type_admits(self) -> None:
        self.assertEqual(values.BITCOIN_NETWORKS, get_args(values.BitcoinNetwork.__value__))


# One hash160 and one witness program in the string of each network. The
# bc1q and tb1q strings are BIP-173's own examples, and 1A1z... is the
# address of the genesis block's output.
HASH160 = "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
P2PKH = bytes.fromhex("76a914" + HASH160 + "88ac")
P2SH = bytes.fromhex("a914" + HASH160 + "87")
P2WPKH = bytes.fromhex("0014751e76e8199196d454941c45d1b3a323f1433bd6")
P2TR = bytes.fromhex("51203114ee06015c28efc70b867b6aa3d2aaafadf37d07c1a10873d03301f41f00bc")
MAIN = {
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": P2PKH,
    "3Ai1JZ8pdJb2ksieUV8FsxSNVJCpoPi8W6": P2SH,
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4": P2WPKH,
    "bc1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qk730p9": P2TR,
}
TEST = {
    "mpXwg4jMtRhuSpVq4xS3HFHmCmWp9NyGKt": P2PKH,
    "2N2GDNJ4rEm6NxfMC9ck8VuRdheQzXWaNZv": P2SH,
    "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx": P2WPKH,
    "tb1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qpk8qm2": P2TR,
}
REGTEST = {
    "mpXwg4jMtRhuSpVq4xS3HFHmCmWp9NyGKt": P2PKH,
    "2N2GDNJ4rEm6NxfMC9ck8VuRdheQzXWaNZv": P2SH,
    "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080": P2WPKH,
    "bcrt1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qv0dxws": P2TR,
}
STRINGS: dict[values.BitcoinNetwork, dict[str, bytes]] = {
    "main": MAIN,
    "testnet4": TEST,
    "signet": TEST,
    "regtest": REGTEST,
}


class BitcoinAddresses(unittest.TestCase):
    """Definitions And Test Vectors, Bitcoin address: a string names a Bitcoin
    address only when it is a string of the network whose chain the Fuzz client
    reads; the Bitcoin address is its script."""

    def test_each_network_reads_its_own_strings_as_their_scripts(self) -> None:
        for network, strings in STRINGS.items():
            for text, script in strings.items():
                with self.subTest(network=network, text=text):
                    self.assertEqual(values.bitcoin_address(text, network), script)

    def test_a_string_of_another_network_names_no_bitcoin_address(self) -> None:
        for network, own in STRINGS.items():
            others = {text for strings in STRINGS.values() for text in strings} - set(own)
            for text in sorted(others):
                with self.subTest(network=network, text=text), self.assertRaises(RefusedError):
                    values.bitcoin_address(text, network)

    def test_testnet4_and_signet_read_the_same_strings(self) -> None:
        # Definitions And Test Vectors, Bitcoin address gives testnet and
        # signet the same tb, 0x6f and 0xc4.
        self.assertEqual(STRINGS["testnet4"], STRINGS["signet"])

    def test_regtest_reads_bcrt_and_the_test_versions(self) -> None:
        # Definitions And Test Vectors, Bitcoin address names no regtest strings; these are
        # Bitcoin Core's, as every regtest tool writes them.
        self.assertEqual(set(REGTEST) - set(TEST), {t for t in REGTEST if t.startswith("bcrt1")})

    def test_one_program_on_two_networks_is_one_script(self) -> None:
        main = values.bitcoin_address(
            "bc1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qk730p9", "main"
        )
        signet = values.bitcoin_address(
            "tb1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qpk8qm2", "signet"
        )
        self.assertEqual(main, signet)

    def test_a_bech32_string_in_capitals_counts_and_in_mixed_case_does_not(self) -> None:
        text = "bc1pxy2wupspts5wl3ctseak4g7j42h6mumaqlq6zzrn6qesraqlqz7qk730p9"
        self.assertEqual(values.bitcoin_address(text.upper(), "main"), P2TR)
        with self.assertRaises(RefusedError):
            values.bitcoin_address(text[:20] + text[20:].upper(), "main")


class ScriptTypes(unittest.TestCase):
    """What kind of script a Bitcoin address is, and its string on a network."""

    def test_each_kind_of_script_is_named(self) -> None:
        p2wsh = bytes.fromhex("0020" + "11" * 32)
        found = {
            P2PKH: "p2pkh",
            P2SH: "p2sh",
            P2WPKH: "p2wpkh",
            P2TR: "p2tr",
            p2wsh: "p2wsh",
            bytes.fromhex("5210" + "22" * 16): "witness",
        }
        for script, kind in found.items():
            with self.subTest(kind=kind):
                self.assertEqual(values.script_type(values.BitcoinAddress(script)), kind)

    def test_a_script_that_is_no_address_has_no_type(self) -> None:
        for script in (b"", b"\x6a\x0bhello world", b"\x51", P2PKH[:-1], P2WPKH + b"\x00"):
            with self.subTest(script=script.hex()):
                self.assertIsNone(values.script_type(values.BitcoinAddress(script)))

    def test_the_string_of_a_script_reads_back_as_the_script(self) -> None:
        for network, strings in STRINGS.items():
            for text, script in strings.items():
                with self.subTest(network=network, text=text):
                    address = values.BitcoinAddress(script)
                    self.assertEqual(values.address_text(address, network), text)

    def test_a_script_that_is_no_address_has_no_string(self) -> None:
        with self.assertRaises(RefusedError):
            values.address_text(values.BitcoinAddress(b"\x6a\x00"), "main")


# H1 of words-file-whole: the SHA-256 of the bytes "exam file one".
H1 = values.file_hash("c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf")


class TheFile(unittest.TestCase):
    """Bytes are the file named by a hash when their SHA-256 is that hash."""

    def test_the_whole_file_is_the_file(self) -> None:
        self.assertTrue(values.is_the_file(b"exam file one", H1))

    def test_a_part_of_the_file_is_not_the_file(self) -> None:
        self.assertFalse(values.is_the_file(b"exam f", H1))

    def test_another_file_is_not_the_file(self) -> None:
        self.assertFalse(values.is_the_file(b"exam file two", H1))

    def test_no_bytes_are_the_file_of_the_empty_hash(self) -> None:
        empty = values.file_hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertTrue(values.is_the_file(b"", empty))
        self.assertFalse(values.is_the_file(b"", H1))


if __name__ == "__main__":
    unittest.main()
