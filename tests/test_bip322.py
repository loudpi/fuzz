"""BIP-322 signatures against BIP-322's own test vectors (fixtures/bip322, from bitcoin/bips).

loudpi.fuzz.model.bip322.signs_bitcoin() is the model's "the Bitcoin address
signs". The Fuzz text counts simple and full signatures valid at time 0 and
age 0, and Legacy for P2PKH alone; never proof of funds.
"""

import base64
import json
import unittest
from pathlib import Path
from random import Random

from loudpi.fuzz import bip340
from loudpi.fuzz.events.nip01 import JsonObject
from loudpi.fuzz.model import ecdsa
from loudpi.fuzz.model.bip322 import signs_bitcoin
from loudpi.fuzz.model.values import BitcoinNetwork, bitcoin_address

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "bip322"
BASIC = json.loads((FIXTURES / "basic-test-vectors.json").read_text(encoding="utf-8"))
GENERATED = json.loads((FIXTURES / "generated-test-vectors.json").read_text(encoding="utf-8"))


def signs(text: str, message: str, signature: str) -> bool:
    # BIP-322's own vectors give mainnet strings, and Bitcoin Core's and the
    # made-up ones regtest strings. A signature commits to the script alone,
    # so each string is read on the network it belongs to.
    regtest = text.startswith("bcrt1") or text[0] in "mn2"
    network: BitcoinNetwork = "regtest" if regtest else "main"
    return signs_bitcoin(bitcoin_address(text, network), message.encode("utf-8"), signature)


def simple(source: JsonObject, kind: str) -> list[JsonObject]:
    return [vector for vector in source["simple"] if vector["type"] == kind]


class Simple(unittest.TestCase):
    def test_a_p2wpkh_signature_holds_when_the_bip_says_it_does(self) -> None:
        for vector in simple(BASIC, "p2wpkh") + simple(GENERATED, "p2wpkh"):
            for signature in vector["bip322_signatures"]:
                with self.subTest(message=vector["message"], signature=signature[:16]):
                    self.assertTrue(signs(vector["address"], vector["message"], signature))

    def test_a_p2tr_signature_holds_with_or_without_its_prefix(self) -> None:
        for vector in simple(BASIC, "p2tr") + simple(GENERATED, "p2tr"):
            (signature,) = vector["bip322_signatures"]
            body = signature.removeprefix("smp")
            for given in (body, "smp" + body):
                with self.subTest(given=given[:16]):
                    self.assertTrue(signs(vector["address"], vector["message"], given))

    def test_a_signature_never_holds_for_another_message(self) -> None:
        for vector in simple(BASIC, "p2wpkh") + simple(BASIC, "p2tr"):
            for signature in vector["bip322_signatures"]:
                with self.subTest(signature=signature[:16]):
                    self.assertFalse(signs(vector["address"], vector["message"] + "!", signature))

    def test_each_error_vector_of_the_bip_does_not_hold(self) -> None:
        for vector in BASIC["error"] + GENERATED["error"]:
            with self.subTest(description=vector["description"]):
                self.assertFalse(signs(vector["address"], vector["message"], vector["signature"]))

    def test_a_p2wsh_multisig_signature_holds_when_the_bip_says_it_does(self) -> None:
        # The witness script runs in loudpi.fuzz.model.script.
        kinds = ("p2wsh-multisig-2of2", "p2wsh-multisig-3of3")
        vectors = [
            v for kind in kinds for source in (BASIC, GENERATED) for v in simple(source, kind)
        ]
        self.assertTrue(vectors)
        for vector in vectors:
            for signature in vector["bip322_signatures"]:
                with self.subTest(kind=vector["type"], signature=signature[:16]):
                    self.assertTrue(signs(vector["address"], vector["message"], signature))
                    self.assertFalse(signs(vector["address"], vector["message"] + "!", signature))


def full_of(witness: bytes, to_spend_txid: str) -> str:
    """The full form of a simple signature: BIP-322's to_sign at version 0,
    lock time 0 and sequence 0, carrying the simple form's witness."""
    to_sign = (
        bytes(4)  # version 0
        + b"\x00\x01"  # segwit marker and flag
        + b"\x01"
        + bytes.fromhex(to_spend_txid)[::-1]
        + bytes(4)  # output 0
        + b"\x00"  # no scriptSig
        + bytes(4)  # sequence 0
        + b"\x01"
        + bytes(8)  # 0 sats
        + b"\x01\x6a"  # OP_RETURN
        + witness
        + bytes(4)  # lock time 0
    )
    return "ful" + base64.b64encode(to_sign).decode("ascii")


# Full signatures of "Hello World" by a key made up for these tests and never
# funded, the SHA-256 of "a made-up test key, never funded". Bitcoin Core
# v31.1 signed each to_sign: bitcoin-tx for P2WPKH, and a regtest wallet
# holding tr(key) for P2TR, each given to_spend's one output as the coin spent.
MADE_UP_P2WPKH = "bc1qq4fmmtt3864ucfv708hh4p3qewltucwjr4cnq7"
MADE_UP_P2TR = "bcrt1pfj6yexpw7t9crehnz5gnmaeljcn77qhwjxjcng28xun9ntqqzjvsuy8sch"
# nVersion 2, nLockTime 0, nSequence 0.
P2WPKH_VERSION_2 = (
    "fulAgAAAAABATH/f/FtGXNmoh9bICFyEOSJxqwtcCp69GHKNesvnufMAAAAAAAAAAAAAQAAAAAAAAAAAWoCR"
    "zBEAiAYn9gmdcLK6nLaxghCfDqKUni/MDfIlCTOvK0foBzxSQIgS4PfF7ivLXVyohEKaZuV0avLZjuTll9LU"
    "t43GDdlLQABIQMwOwVAzzGT7ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAA="
)
P2TR_VERSION_2 = (
    "fulAgAAAAABAaeG0ckXADiMgKlHHVu/nQKb6IeCOjGlnUrHHBURdoB7AAAAAAAAAAAAAQAAAAAAAAAAAWoBQ"
    "MlEGPl9btbkC/wrCmV31Ryxc/yuyW0rBUDuROdVoBeI/in5ekrGElKOIhmT4rKIBotMr3WOsBtvBlzPiBwCX"
    "tsAAAAA"
)
# nVersion 2 with nSequence 1: valid at time 0 and age 1.
P2WPKH_VERSION_2_AGE_1 = (
    "fulAgAAAAABATH/f/FtGXNmoh9bICFyEOSJxqwtcCp69GHKNesvnufMAAAAAAABAAAAAQAAAAAAAAAAAWoCR"
    "zBEAiBGxXEAVwZEYjFvHe4SjGpaOr/HngK+OXjAW0/pttFJjQIgH/DWxXQuv1xEzpUeigAHr2Hlvkl+9qseS"
    "seBIbeNnRgBIQMwOwVAzzGT7ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAA="
)
# nVersion 3: BIP-322's upgradeable rules allow only 0 and 2.
P2WPKH_VERSION_3 = (
    "fulAwAAAAABATH/f/FtGXNmoh9bICFyEOSJxqwtcCp69GHKNesvnufMAAAAAAAAAAAAAQAAAAAAAAAAAWoCR"
    "zBEAiB1HotHiTsN9AFDwdHXgRitzbxw3yJK95/vQZZ3TXN5BAIgKIQ4rxjRgeaH9WFUbcDQL2UyBLy9RLU2G"
    "noXBlnY1CoBIQMwOwVAzzGT7ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAA="
)


# Full signatures of "Hello World" by the P2PKH of the same made-up key,
# signed by bitcoin-tx: BIP-322's full form on P2PKH puts the signature and
# the key in to_sign's scriptSig, and serializes to_sign with no witness.
MADE_UP_P2PKH = "1VAhP653FrmPeWbNN2TY5Jav4yPaKqK9E"
# nVersion 0, and nVersion 2, each with nLockTime 0 and nSequence 0.
P2PKH_FULL = (
    "fulAAAAAAGkdczh+bBEk6D6WYZH8M1gmXYSotmctvwWNFUoeSZ9zAAAAABqRzBEAiAV6MEt6oDgAHtr54JO0"
    "91QOdcYeRo2nga/OWM+vKoEbQIgEWuqOpHXVYERxdmvw5+sbGA45CcOKAAYIJZmMiiRz2gBIQMwOwVAzzGT7"
    "ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAABAAAAAAAAAAABagAAAAA="
)
P2PKH_FULL_VERSION_2 = (
    "fulAgAAAAGkdczh+bBEk6D6WYZH8M1gmXYSotmctvwWNFUoeSZ9zAAAAABqRzBEAiBhVp5fwQSZBeN1EUOuO"
    "13kYm7ZKPKDa8O8uDmLVdqWDQIgMD1k7HzolWS4s02EjNowovUavI5uU/2qQRoGphBWEAsBIQMwOwVAzzGT7"
    "ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAABAAAAAAAAAAABagAAAAA="
)
# nSequence 1, and nLockTime 1.
P2PKH_FULL_AGE_1 = (
    "fulAgAAAAGkdczh+bBEk6D6WYZH8M1gmXYSotmctvwWNFUoeSZ9zAAAAABqRzBEAiA7xywFkznrDYo81sYp0"
    "Jq8vQaCHnC2S93nVE3dwkSYtAIgUKuP4i7BL5Sq2JPIeC/X3JexEJHRoVLf+9e4opixr8gBIQMwOwVAzzGT7"
    "ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgEAAAABAAAAAAAAAAABagAAAAA="
)
P2PKH_FULL_TIME_1 = (
    "fulAgAAAAGkdczh+bBEk6D6WYZH8M1gmXYSotmctvwWNFUoeSZ9zAAAAABqRzBEAiA1B8e/q8Pk8cZd8a88R"
    "z+agmeHpTE25jo63OKj89pZgwIgXNUDB0cXSLnwOPpRotWvbCqJgK9HzXhzPKdtYZpGimgBIQMwOwVAzzGT7"
    "ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAABAAAAAAAAAAABagEAAAA="
)

# Signed ALL|ANYONECANPAY: BIP-322 asks for SIGHASH_ALL.
P2PKH_FULL_ANYONECANPAY = (
    "fulAAAAAAGkdczh+bBEk6D6WYZH8M1gmXYSotmctvwWNFUoeSZ9zAAAAABqRzBEAiBm9YOcMpTdwuHUIX2MZ"
    "NmxUnQgfRJUBaM6aRuY+INW2gIgLhvAjXNx+X1yTT3zIx6c2m5KzFrbNaeR2Acj9mj1JgWBIQMwOwVAzzGT7"
    "ZoFFHVVjX7oXLeoQRJXJavFDDTgqUCQlgAAAAABAAAAAAAAAAABagAAAAA="
)


def script_sig_of(signature: str) -> tuple[bytes, bytes, bytes]:
    """A full signature's to_sign with no witness, cut around its one scriptSig."""
    raw = base64.b64decode(signature.removeprefix("ful"))
    at = 4 + 1 + 36
    size = raw[at]
    return raw[: at + 1], raw[at + 1 : at + 1 + size], raw[at + 1 + size :]


def with_script_sig(signature: str, script_sig: bytes) -> str:
    """The same full signature with another scriptSig. A legacy signature
    does not sign the scriptSig, so the ECDSA signature in it still holds."""
    head, _, tail = script_sig_of(signature)
    raw = head[:-1] + bytes([len(script_sig)]) + script_sig + tail
    return "ful" + base64.b64encode(raw).decode("ascii")


def pushes(script_sig: bytes) -> tuple[bytes, bytes]:
    """The two direct pushes of a P2PKH scriptSig: the signature and the key."""
    signature = script_sig[1 : 1 + script_sig[0]]
    rest = script_sig[1 + script_sig[0] :]
    return signature, rest[1 : 1 + rest[0]]


def high_s(signature: bytes) -> bytes:
    """The same DER signature with s replaced by n - s, which also verifies."""
    r_size = signature[3]
    r = signature[4 : 4 + r_size]
    s = int.from_bytes(signature[6 + r_size : -1], "big")
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    flipped = (order - s).to_bytes(33, "big").lstrip(b"\x00")
    if flipped[0] & 0x80:
        flipped = b"\x00" + flipped
    body = b"\x02" + bytes([r_size]) + r + b"\x02" + bytes([len(flipped)]) + flipped
    return b"\x30" + bytes([len(body)]) + body + signature[-1:]


class Full(unittest.TestCase):
    def test_a_full_signature_valid_at_time_0_and_age_0_holds(self) -> None:
        # BIP-322's tx_hashes give to_spend's txid for each message signed
        # by the basic P2WPKH address.
        txids = {v["message"]: v["to_spend_tx_hash"] for v in BASIC["tx_hashes"]}
        for vector in simple(BASIC, "p2wpkh"):
            for signature in vector["bip322_signatures"]:
                witness = base64.b64decode(signature.removeprefix("smp"))
                given = full_of(witness, txids[vector["message"]])
                with self.subTest(signature=signature[:16]):
                    self.assertTrue(signs(vector["address"], vector["message"], given))
                    self.assertFalse(signs(vector["address"], "another", given))

    def test_a_full_signature_with_a_time_lock_does_not_count(self) -> None:
        # The BIP's full vectors set version 2, lock time 2016 and sequence
        # 2016, so each is valid at time 2016 and age 2016, never at time 0
        # and age 0, which the Fuzz text requires.
        for vector in GENERATED["full"]:
            if vector["type"] in ("p2wpkh", "p2tr"):
                (signature,) = vector["bip322_signatures"]
                with self.subTest(kind=vector["type"]):
                    self.assertEqual(vector["lock_time"], 2016)
                    self.assertFalse(signs(vector["address"], vector["message"], signature))

    def test_a_full_signature_with_version_2_valid_at_time_0_and_age_0_holds(self) -> None:
        # BIP-322 lets to_sign's nVersion be 0 or 2; at nLockTime 0 and
        # nSequence 0 either is valid at time 0 and age 0, which counts.
        for text, given in ((MADE_UP_P2WPKH, P2WPKH_VERSION_2), (MADE_UP_P2TR, P2TR_VERSION_2)):
            with self.subTest(text=text):
                self.assertTrue(signs(text, "Hello World", given))
                self.assertFalse(signs(text, "another", given))

    def test_a_full_signature_with_version_2_and_an_age_does_not_count(self) -> None:
        self.assertFalse(signs(MADE_UP_P2WPKH, "Hello World", P2WPKH_VERSION_2_AGE_1))

    def test_a_full_signature_with_a_version_other_than_0_or_2_does_not_count(self) -> None:
        self.assertFalse(signs(MADE_UP_P2WPKH, "Hello World", P2WPKH_VERSION_3))

    def test_proof_of_funds_never_counts(self) -> None:
        for vector in GENERATED["proof_of_funds"]:
            for signature in vector["bip322_signatures"]:
                with self.subTest(kind=vector["type"]):
                    self.assertTrue(signature.startswith("pof"))
                    self.assertFalse(signs(vector["address"], vector["message"], signature))


class FullP2PKH(unittest.TestCase):
    def test_a_full_signature_on_p2pkh_valid_at_time_0_and_age_0_holds(self) -> None:
        for given in (P2PKH_FULL, P2PKH_FULL_VERSION_2):
            with self.subTest(given=given[:12]):
                self.assertTrue(signs(MADE_UP_P2PKH, "Hello World", given))
                self.assertFalse(signs(MADE_UP_P2PKH, "another", given))

    def test_a_full_signature_on_p2pkh_at_a_time_or_an_age_does_not_count(self) -> None:
        for given in (P2PKH_FULL_AGE_1, P2PKH_FULL_TIME_1):
            with self.subTest(given=given[-12:]):
                self.assertFalse(signs(MADE_UP_P2PKH, "Hello World", given))

    def test_a_full_signature_on_p2pkh_holds_only_for_its_own_address(self) -> None:
        self.assertFalse(signs(CORE_P2PKH, "Hello World", P2PKH_FULL))
        self.assertFalse(signs(MADE_UP_P2WPKH, "Hello World", P2PKH_FULL))

    def test_the_required_rules_hold_on_the_scriptsig(self) -> None:
        # BIP-322's required rules, checked in full: each scriptSig below
        # carries an ECDSA signature that verifies, and each breaks a rule.
        _, script_sig, _ = script_sig_of(P2PKH_FULL)
        signature, key = pushes(script_sig)
        self.assertEqual(signature[-1], 0x01)
        broken = {
            "LOW_S": bytes([len(high_s(signature))]) + high_s(signature) + bytes([len(key)]) + key,
            "MINIMALDATA": b"\x4c" + bytes([len(signature)]) + signature + bytes([len(key)]) + key,
            "CLEANSTACK": b"\x51" + script_sig,
        }
        self.assertTrue(
            signs(MADE_UP_P2PKH, "Hello World", with_script_sig(P2PKH_FULL, script_sig))
        )
        for rule, given in broken.items():
            with self.subTest(rule=rule):
                self.assertFalse(
                    signs(MADE_UP_P2PKH, "Hello World", with_script_sig(P2PKH_FULL, given))
                )
        with self.subTest(rule="SIGHASH_ALL"):
            self.assertFalse(signs(MADE_UP_P2PKH, "Hello World", P2PKH_FULL_ANYONECANPAY))


# Bitcoin Core's test of signmessage (test/functional/rpc_signmessage.py),
# checked with bitcoind's verifymessage on regtest.
CORE_P2PKH = "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB"
CORE_MESSAGE = "This is just a test message"
CORE_SIGNATURE = (
    "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0="
)
# The P2WPKH of the same key.
CORE_P2WPKH = "bcrt1qvza2pay5kwxw8j2qm6n87wqym3fdr7u5c64ldt"


class Recovery(unittest.TestCase):
    def test_a_signature_verifies_by_the_key_recovered_from_it(self) -> None:
        # recover() does not verify again, so this shows that it need not.
        random = Random(322)
        for _ in range(8):
            digest = random.randbytes(32)
            r = random.randrange(1, bip340.n)
            s = random.randrange(1, bip340.n)
            for recovery_id in range(4):
                with self.subTest(digest=digest.hex(), r=r, s=s, recovery_id=recovery_id):
                    key = ecdsa.recover(digest, r, s, recovery_id)
                    self.assertTrue(key is None or ecdsa.verify(digest, key, r, s))

    def test_the_key_that_signed_is_recovered(self) -> None:
        random = Random(323)
        for _ in range(4):
            secret, nonce = random.randrange(1, bip340.n), random.randrange(1, bip340.n)
            digest = random.randbytes(32)
            key, R = bip340.point_mul(bip340.G, secret), bip340.point_mul(bip340.G, nonce)
            assert key is not None and R is not None
            z = int.from_bytes(digest, "big")
            s = pow(nonce, -1, bip340.n) * (z + R[0] * secret) % bip340.n
            found = [ecdsa.recover(digest, R[0], s, recovery_id) for recovery_id in (0, 1)]
            self.assertEqual(found[R[1] & 1], key)
            self.assertNotEqual(found[1 - (R[1] & 1)], key)


class Legacy(unittest.TestCase):
    def test_a_legacy_signature_holds_for_a_p2pkh_address(self) -> None:
        self.assertTrue(signs(CORE_P2PKH, CORE_MESSAGE, CORE_SIGNATURE))

    def test_a_legacy_signature_does_not_hold_for_another_message(self) -> None:
        self.assertFalse(signs(CORE_P2PKH, CORE_MESSAGE + ".", CORE_SIGNATURE))

    def test_a_legacy_signature_counts_for_no_other_type_of_address(self) -> None:
        # The P2WPKH of the same key: the Fuzz text counts Legacy for P2PKH alone.
        self.assertFalse(signs(CORE_P2WPKH, CORE_MESSAGE, CORE_SIGNATURE))

    def test_a_bip_137_signature_never_counts(self) -> None:
        # BIP-137 keeps r and s and adds 4 to the header for P2SH-P2WPKH and
        # 8 for P2WPKH; the Core signature's header is 32, a compressed key.
        data = base64.b64decode(CORE_SIGNATURE)
        self.assertEqual(data[0], 32)
        for text, header in (
            (CORE_P2WPKH, 40),
            (CORE_P2PKH, 40),
        ):
            given = base64.b64encode(bytes([header]) + data[1:]).decode("ascii")
            with self.subTest(text=text):
                self.assertFalse(signs(text, CORE_MESSAGE, given))

    def test_a_simple_signature_never_counts_for_a_p2pkh_address(self) -> None:
        self.assertFalse(signs(CORE_P2PKH, CORE_MESSAGE, "smp" + CORE_SIGNATURE))


if __name__ == "__main__":
    unittest.main()
