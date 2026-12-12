"""The Fuzz OP_RETURN: encode a patron's key, decode it back, judge a transaction.

A patronage transaction carries one output whose script is exactly

    6a 24 46555a5a <32 byte x-only public key>

OP_RETURN (6a), a push of 36 bytes (24), the ASCII prefix FUZZ, and the
patron's Nostr key. The payload is 36 bytes, the script 38. payload() gives
the payload alone, for wallets that take OP_RETURN data in a field, which
`loudpi-fuzz encode` prints, and check_memo() checks such a payload. A Fuzz client
that builds the payment needs neither: it writes the script into a PSBT.

Decoder rules:
1. Only that exact script counts. Any other length, opcode or prefix is not Fuzz.
2. The key must be a valid x-only point on secp256k1. An output that fails this
   is not a Fuzz output and does not count toward rule 3.
3. Exactly one Fuzz output names the patron. A second one voids
   the attribution, though the payment still reaches the publisher.
4. Other OP_RETURN outputs are ignored.
5. The value of the Fuzz output is ignored.
6. Inputs and source addresses play no part.

verdict() applies the rules and names the rule that decided each output and
the transaction. patron() is verdict().patron. VECTORS, vectors/vectors.json
beside this module, holds the cases every reader is tested against,
and a client may serve it as it is.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from . import bip340
from .bitcoin import TxOutput
from .model.values import RefusedError

# The Mark of the Fuzz text these rules follow, and the status the text gives it.
MARK = "III"
MARK_STATUS = "draft"
# The version of the Fuzz text. Mark III is Fuzz 3.0.0, and the text counts
# MAJOR.MINOR.PATCH: a major may break Fuzz clients, a minor is a compatible
# change, a patch changes wording only.
VERSION = "3.0.0"
# The decoder vectors, shipped with the package.
VECTORS = Path(__file__).resolve().parent / "vectors" / "vectors.json"

# The Fuzz kinds. 3740 is the address record, 39741 the publication and
# 39740 the patron proof, a key's "this transaction is mine". The Fuzz text's
# test vectors (https://cassius66.com/posts/fuzz/test-vectors.md) fix the three numbers. Each
# number is written here alone and every other module reads these names.
# Docstrings use K_ADDR, K_AUTH and K_PAT for whatever ADDRESS_KIND,
# PUBLICATION_KIND and PATRON_PROOF_KIND hold.
ADDRESS_KIND = 3740  # Fuzz, Address record
PUBLICATION_KIND = 39741  # Fuzz, Publication
PATRON_PROOF_KIND = 39740  # Fuzz, Patron proof
KINDS = {
    ADDRESS_KIND: "address record",
    PUBLICATION_KIND: "publication",
    PATRON_PROOF_KIND: "patron proof",
}
# The three kinds Fuzz adds, at the numbers the Fuzz text fixes.
FUZZ_KINDS = (ADDRESS_KIND, PUBLICATION_KIND, PATRON_PROOF_KIND)
# Each kind by the Fuzz text's noun for it.
KIND_NAMES = {
    "address record": ADDRESS_KIND,
    "publication": PUBLICATION_KIND,
    "patron proof": PATRON_PROOF_KIND,
}

OP_RETURN = 0x6A
PREFIX = b"FUZZ"
KEY_SIZE = 32
PAYLOAD_SIZE = len(PREFIX) + KEY_SIZE  # 36
SCRIPT_SIZE = 2 + PAYLOAD_SIZE  # 38
# All OP_RETURN data in one patronage transaction stays within this many bytes.
DATA_BUDGET = 42

# The decoder rules above, as a client and the CLI state them.
RULES = {
    1: "Only the exact 38 byte script 6a 24 46555a5a <32 byte key> counts.",
    2: "The key must be a valid x-only point on secp256k1, else the output does not count.",
    3: "Exactly one Fuzz output names the patron. Two or more void it.",
    4: "Other OP_RETURN outputs are ignored.",
    5: "The value of the Fuzz output is ignored.",
    6: "Inputs and source addresses play no part.",
}

# What verdict() found in one output: the tokens of the Fuzz text's decoding.
COUNTED = "fuzz"  # a counted Fuzz output, the only one in the transaction
VOID = "void"  # a counted Fuzz output, in a transaction with two or more
OFF_CURVE = "off-curve"  # the Fuzz layout with a key that is no point on the curve
NEAR_MISS = "near-miss"  # an OP_RETURN holding the prefix, but not the exact layout
OTHER = "other-op-return"  # any other OP_RETURN
PLAIN = "plain"  # an output that is no OP_RETURN
OUTCOMES = {
    COUNTED: "a counted Fuzz output, the only one in the transaction",
    VOID: "a counted Fuzz output, in a transaction with two or more",
    OFF_CURVE: "the Fuzz layout with a key that is no point on the curve",
    NEAR_MISS: "an OP_RETURN holding the FUZZ prefix, but not the exact layout",
    OTHER: "any other OP_RETURN",
    PLAIN: "an output that is no OP_RETURN",
}

MEMO = re.compile(r"46555a5a[0-9a-f]{64}")
# The prefix as raw bytes, or as the ASCII of its hex in either case.
PREFIX_FORMS = (PREFIX, PREFIX.hex().encode(), PREFIX.hex().upper().encode())


@dataclass(frozen=True)
class Output:
    """What the decoder rules make of one output, and the rule that decided it."""

    index: int
    outcome: str
    rule: int
    # The 32 byte key of the Fuzz layout, on the curve or not, else None.
    key: str | None = None


@dataclass(frozen=True)
class Verdict:
    """The patron of a transaction, or None, the rule that decided it, and every output."""

    patron: str | None
    rule: int
    outputs: tuple[Output, ...]


def is_x_only_key(key: bytes) -> bool:
    """True if key is 32 bytes and names a point on secp256k1 (BIP340)."""
    return len(key) == KEY_SIZE and bip340.lift_x(int.from_bytes(key, "big")) is not None


def payload(pubkey_hex: str) -> str:
    """Return the 36 byte payload for a patron key, as 72 lowercase hex characters."""
    key = bytes.fromhex(pubkey_hex)
    if not is_x_only_key(key):
        raise RefusedError("not a valid 32 byte x-only public key")
    return (PREFIX + key).hex()


def check_memo(memo: object) -> str:
    """The patron key of a payload, which must be lowercase 46555a5a plus 64 hex
    with a key on the curve. Raises ValueError otherwise.

    An uppercase memo is refused: a wallet that takes it as text writes its 72
    ASCII characters, not its 36 bytes.
    """
    if not isinstance(memo, str) or not MEMO.fullmatch(memo):
        raise RefusedError("the memo is not lowercase 46555a5a followed by 64 hex characters")
    key = memo[len(PREFIX) * 2 :]
    if not is_x_only_key(bytes.fromhex(key)):
        raise RefusedError("the memo's key is not a point on secp256k1")
    return key


def encode(pubkey_hex: str) -> str:
    """Return the Fuzz output for a patron key, as lowercase hex."""
    return bytes([OP_RETURN, PAYLOAD_SIZE]).hex() + payload(pubkey_hex)


def layout_key(script: bytes) -> bytes | None:
    """The 32 key bytes when script has the exact Fuzz layout, on the curve or not."""
    if len(script) != SCRIPT_SIZE or script[0] != OP_RETURN or script[1] != PAYLOAD_SIZE:
        return None
    if script[2:6] != PREFIX:
        return None
    return script[6:]


def decode(script_hex: str) -> str | None:
    """Return the patron key if script_hex is a Fuzz output, else None."""
    try:
        script = bytes.fromhex(script_hex)
    except ValueError:
        return None
    key = layout_key(script)
    return key.hex() if key is not None and is_x_only_key(key) else None


def judge(index: int, script_hex: object) -> Output:
    """Fuzz Patronage, Fuzz Output, for one output. A valid Fuzz output comes back as COUNTED."""
    try:
        script = bytes.fromhex(script_hex) if isinstance(script_hex, str) else b""
    except ValueError:
        script = b""
    if not script or script[0] != OP_RETURN:
        return Output(index, PLAIN, 1)
    key = layout_key(script)
    if key is not None:
        if is_x_only_key(key):
            return Output(index, COUNTED, 3, key.hex())
        return Output(index, OFF_CURVE, 2, key.hex())
    if any(form in script for form in PREFIX_FORMS):
        return Output(index, NEAR_MISS, 1)
    return Output(index, OTHER, 4)


def verdict(outputs: Sequence[TxOutput]) -> Verdict:
    """Apply the six decoder rules to the outputs of a transaction, in order.

    Inputs are never read (rule 6), so none are given. The transaction's
    rule is 3 when it names a patron or voids one, 5 when its one Fuzz output
    carries a value, and otherwise the rule that set aside the closest miss:
    2 for an off-curve key, 1 for a near miss, else 3, since no output
    carries the script.
    """
    judged = [judge(index, output.script) for index, output in enumerate(outputs)]
    found = [output for output in judged if output.outcome == COUNTED]
    if len(found) > 1:
        judged = [Output(o.index, VOID, 3, o.key) if o.outcome == COUNTED else o for o in judged]
        return Verdict(None, 3, tuple(judged))
    if len(found) == 1:
        [only] = found
        if outputs[only.index].sats > 0:
            judged[only.index] = Output(only.index, COUNTED, 5, only.key)
            return Verdict(only.key, 5, tuple(judged))
        return Verdict(only.key, 3, tuple(judged))
    outcomes = {output.outcome for output in judged}
    rule = 2 if OFF_CURVE in outcomes else 1 if NEAR_MISS in outcomes else 3
    return Verdict(None, rule, tuple(judged))


def patron(outputs: Sequence[TxOutput]) -> str | None:
    """Return the patron key the outputs of a transaction name, or None.

    A transaction with no Fuzz output, or with more than
    one, has no patron.
    """
    return verdict(outputs).patron
