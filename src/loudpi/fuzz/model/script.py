"""A Bitcoin script interpreter for the P2SH and P2WSH spends BIP-322 checks.

run() executes one script on a stack and gives the stack it leaves, or None
when the script fails or uses an opcode this module does not check, which
does not count. It applies consensus and the rules BIP-322 names, as Bitcoin
Core's EvalScript does: BIP-66's strict DER and LOW_S, STRICTENC on keys,
compressed keys in a witness script, NULLDUMMY, NULLFAIL, MINIMALDATA on
pushes and numbers, MINIMALIF in a witness script, no OP_CODESEPARATOR, no
NOP left for upgrades, and BIP-65's and BIP-112's time locks read at time 0
and age 0, as BIP-322's to_sign has lock time 0 and sequence 0. The caller
checks CLEANSTACK with clean().

The opcodes checked: every push, OP_1NEGATE and OP_1 to OP_16, OP_NOP, OP_IF,
OP_NOTIF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN, the stack ops, OP_SIZE,
OP_EQUAL(VERIFY), OP_NOT, OP_0NOTEQUAL, the hash ops, OP_CHECKSIG(VERIFY) and
OP_CHECKMULTISIG(VERIFY). Any other makes run() give None when it runs, and a
disabled one, OP_VERIF or OP_VERNOTIF anywhere in the script. Signatures are
checked by the caller's checksig, which holds the signature message (legacy
or BIP-143).
"""

import hashlib
from collections.abc import Callable

from .. import wire

# checksig(signature with its sighash byte, public key, script code)
type CheckSig = Callable[[bytes, bytes, bytes], bool]

MAX_SCRIPT = 10_000
MAX_STACK = 1_000
MAX_OPS = 201
MAX_ELEMENT = 520
MAX_MULTISIG_KEYS = 20

OP_0, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x00, 0x4C, 0x4D, 0x4E
OP_1NEGATE, OP_1, OP_16 = 0x4F, 0x51, 0x60
OP_NOP, OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF = 0x61, 0x63, 0x64, 0x67, 0x68
OP_VERIFY, OP_RETURN = 0x69, 0x6A
OP_TOALTSTACK, OP_FROMALTSTACK, OP_2DROP, OP_2DUP = 0x6B, 0x6C, 0x6D, 0x6E
OP_IFDUP, OP_DEPTH, OP_DROP, OP_DUP, OP_NIP, OP_OVER, OP_SWAP = (
    0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x7C,
)  # fmt: skip
OP_SIZE, OP_EQUAL, OP_EQUALVERIFY = 0x82, 0x87, 0x88
OP_NOT, OP_0NOTEQUAL = 0x91, 0x92
OP_RIPEMD160, OP_SHA256, OP_HASH160, OP_HASH256 = 0xA6, 0xA8, 0xA9, 0xAA
OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY = (
    0xAC, 0xAD, 0xAE, 0xAF,
)  # fmt: skip
OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY = 0xB1, 0xB2
OP_CODESEPARATOR = 0xAB
# The opcodes that fail a script wherever they stand, run or not: OP_VERIF and
# OP_VERNOTIF, and those disabled for good (CVE-2010-5137), OP_CAT to
# OP_RIGHT, OP_INVERT to OP_XOR, OP_2MUL, OP_2DIV, and OP_MUL to OP_RSHIFT.
NEVER = frozenset(
    (0x65, 0x66, *range(0x7E, 0x82), *range(0x83, 0x87), 0x8D, 0x8E, *range(0x95, 0x9A))
)
# BIP-112: a sequence argument with this bit set does nothing; this bit
# names a time, not blocks; and the low 16 bits are the age.
SEQUENCE_DISABLE, SEQUENCE_TYPE, SEQUENCE_MASK = 1 << 31, 1 << 22, 0xFFFF


class Fail(Exception):
    """The script fails, or uses what this module does not check."""


def pushes(script: bytes) -> list[bytes] | None:
    """The data a push-only script pushes, in order, or None when it holds
    another opcode, a push that is not minimal or of over MAX_ELEMENT bytes,
    ends inside a push, or is over MAX_SCRIPT bytes."""
    found: list[bytes] = []
    if len(script) > MAX_SCRIPT:
        return None
    try:
        for opcode, data in ops(script):
            if data is None:
                if opcode == OP_1NEGATE or OP_1 <= opcode <= OP_16:
                    found.append(number(small(opcode)))
                    continue
                return None
            if len(data) > MAX_ELEMENT or not minimal(opcode, data):
                return None
            found.append(data)
    except Fail:
        return None
    return found


def ops(script: bytes) -> list[tuple[int, bytes | None]]:
    """Each opcode of script, with the data it pushes, or None for one that
    pushes none; Fail when a push runs past the end."""
    found: list[tuple[int, bytes | None]] = []
    at = 0
    while at < len(script):
        opcode = script[at]
        at += 1
        size = None
        if opcode == OP_0:
            size = 0
        elif opcode < OP_PUSHDATA1:
            size = opcode
        elif opcode in (OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4):
            width = {OP_PUSHDATA1: 1, OP_PUSHDATA2: 2, OP_PUSHDATA4: 4}[opcode]
            if at + width > len(script):
                raise Fail("a push length runs past the end")
            size = int.from_bytes(script[at : at + width], "little")
            at += width
        if size is None:
            found.append((opcode, None))
            continue
        if at + size > len(script):
            raise Fail("a push runs past the end")
        found.append((opcode, script[at : at + size]))
        at += size
    return found


def minimal(opcode: int, data: bytes) -> bool:
    """MINIMALDATA: opcode is the shortest that pushes data."""
    if not data:
        return opcode == OP_0
    if len(data) == 1 and (1 <= data[0] <= 16 or data[0] == 0x81):
        return False  # OP_1 to OP_16 and OP_1NEGATE push these
    if len(data) < OP_PUSHDATA1:
        return opcode == len(data)
    if len(data) <= 0xFF:
        return opcode == OP_PUSHDATA1
    return opcode == (OP_PUSHDATA2 if len(data) <= 0xFFFF else OP_PUSHDATA4)


def small(opcode: int) -> int:
    return -1 if opcode == OP_1NEGATE else opcode - OP_1 + 1


def number(value: int) -> bytes:
    """A script number in its minimal encoding."""
    if value == 0:
        return b""
    magnitude, negative = abs(value), value < 0
    found = bytearray()
    while magnitude:
        found.append(magnitude & 0xFF)
        magnitude >>= 8
    if found[-1] & 0x80:
        found.append(0x80 if negative else 0)
    elif negative:
        found[-1] |= 0x80
    return bytes(found)


def read_number(data: bytes, size: int = 4) -> int:
    """A minimally encoded script number of at most size bytes, or Fail."""
    if len(data) > size:
        raise Fail("a number too long")
    if data and data[-1] & 0x7F == 0 and (len(data) == 1 or not data[-2] & 0x80):
        raise Fail("a number not minimally encoded")
    if not data:
        return 0
    value = int.from_bytes(data, "little")
    if data[-1] & 0x80:
        return -(value & ~(0x80 << (8 * (len(data) - 1))))
    return value


def true(data: bytes) -> bool:
    """A stack element read as a boolean: any byte not zero, but a final
    0x80 alone, negative zero."""
    for at, byte in enumerate(data):
        if byte:
            return not (at == len(data) - 1 and byte == 0x80)
    return False


def clean(stack: list[bytes] | None) -> bool:
    """CLEANSTACK: the script left exactly one element, and it is true."""
    return stack is not None and len(stack) == 1 and true(stack[0])


def run(
    script: bytes, stack: list[bytes], checksig: CheckSig, *, witness: bool, version: int
) -> list[bytes] | None:
    """The stack script leaves when run on stack, or None when it fails.
    witness says it is a witness script (MINIMALIF and compressed keys)."""
    try:
        return _run(script, list(stack), checksig, witness, version)
    except Fail, IndexError:
        return None


def _run(
    script: bytes, stack: list[bytes], checksig: CheckSig, witness: bool, version: int
) -> list[bytes]:
    if len(script) > MAX_SCRIPT:
        raise Fail("the script is too long")
    if any(len(data) > MAX_ELEMENT for data in stack):
        raise Fail("an element too long")
    alt: list[bytes] = []
    branches: list[bool] = []
    count = 0
    for opcode, data in ops(script):
        running = all(branches)
        if opcode > OP_16:
            count += 1
            if count > MAX_OPS:
                raise Fail("too many opcodes")
        if opcode in NEVER or (opcode == OP_CODESEPARATOR and not witness):
            raise Fail(f"opcode {opcode:#04x} fails a script wherever it stands")
        if data is not None:
            if len(data) > MAX_ELEMENT:
                raise Fail("an element too long")
            if running:
                if not minimal(opcode, data):
                    raise Fail("MINIMALDATA")
                stack.append(data)
            continue
        if opcode in (OP_IF, OP_NOTIF):
            taken = False
            if running:
                top = stack.pop()
                if witness and top not in (b"", b"\x01"):
                    raise Fail("MINIMALIF")
                taken = true(top) != (opcode == OP_NOTIF)
            branches.append(taken)
            continue
        if opcode == OP_ELSE:
            if not branches:
                raise Fail("OP_ELSE outside a branch")
            branches[-1] = not branches[-1]
            continue
        if opcode == OP_ENDIF:
            if not branches:
                raise Fail("OP_ENDIF outside a branch")
            branches.pop()
            continue
        if not running:
            continue
        if opcode in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
            # Each key counts as an opcode.
            count += read_number(stack[-1])
            if count > MAX_OPS:
                raise Fail("too many opcodes")
        step(opcode, stack, alt, script, checksig, witness, version)
        if len(stack) + len(alt) > MAX_STACK:
            raise Fail("the stack is too deep")
    if branches:
        raise Fail("a branch left open")
    return stack


def step(
    opcode: int,
    stack: list[bytes],
    alt: list[bytes],
    script: bytes,
    checksig: CheckSig,
    witness: bool,
    version: int,
) -> None:
    """Run one opcode that pushes no data, in a branch taken."""
    if opcode == OP_1NEGATE or OP_1 <= opcode <= OP_16:
        stack.append(number(small(opcode)))
    elif opcode == OP_NOP:
        pass
    elif opcode == OP_VERIFY:
        if not true(stack.pop()):
            raise Fail("OP_VERIFY")
    elif opcode == OP_RETURN:
        raise Fail("OP_RETURN")
    elif opcode == OP_TOALTSTACK:
        alt.append(stack.pop())
    elif opcode == OP_FROMALTSTACK:
        stack.append(alt.pop())
    elif opcode == OP_2DROP:
        stack.pop()
        stack.pop()
    elif opcode == OP_2DUP:
        stack.extend([stack[-2], stack[-1]])
    elif opcode == OP_IFDUP:
        if true(stack[-1]):
            stack.append(stack[-1])
    elif opcode == OP_DEPTH:
        stack.append(number(len(stack)))
    elif opcode == OP_DROP:
        stack.pop()
    elif opcode == OP_DUP:
        stack.append(stack[-1])
    elif opcode == OP_NIP:
        del stack[-2]
    elif opcode == OP_OVER:
        stack.append(stack[-2])
    elif opcode == OP_SWAP:
        stack[-1], stack[-2] = stack[-2], stack[-1]
    elif opcode == OP_SIZE:
        stack.append(number(len(stack[-1])))
    elif opcode in (OP_EQUAL, OP_EQUALVERIFY):
        equal = stack.pop() == stack.pop()
        if opcode == OP_EQUALVERIFY:
            if not equal:
                raise Fail("OP_EQUALVERIFY")
        else:
            stack.append(b"\x01" if equal else b"")
    elif opcode == OP_NOT:
        stack.append(b"\x01" if read_number(stack.pop()) == 0 else b"")
    elif opcode == OP_0NOTEQUAL:
        stack.append(b"\x01" if read_number(stack.pop()) != 0 else b"")
    elif opcode in (OP_RIPEMD160, OP_SHA256, OP_HASH160, OP_HASH256):
        stack.append(digest(opcode, stack.pop()))
    elif opcode in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
        key, signature = stack.pop(), stack.pop()
        check_encoding(key, witness)
        valid = bool(signature) and checksig(signature, key, script)
        if not valid and signature:
            raise Fail("NULLFAIL")
        if opcode == OP_CHECKSIGVERIFY:
            if not valid:
                raise Fail("OP_CHECKSIGVERIFY")
        else:
            stack.append(b"\x01" if valid else b"")
    elif opcode in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
        valid = multisig(stack, script, checksig, witness)
        if opcode == OP_CHECKMULTISIGVERIFY:
            if not valid:
                raise Fail("OP_CHECKMULTISIGVERIFY")
        else:
            stack.append(b"\x01" if valid else b"")
    elif opcode == OP_CHECKLOCKTIMEVERIFY:
        # to_sign's lock time is 0, a height, and its sequence 0, not final.
        if read_number(stack[-1], 5) != 0:
            raise Fail("OP_CHECKLOCKTIMEVERIFY past lock time 0")
    elif opcode == OP_CHECKSEQUENCEVERIFY:
        given = read_number(stack[-1], 5)
        if given < 0:
            raise Fail("OP_CHECKSEQUENCEVERIFY of a negative age")
        if not given & SEQUENCE_DISABLE:
            # to_sign's sequence is 0: an age of 0 blocks.
            if version < 2 or given & SEQUENCE_TYPE or given & SEQUENCE_MASK:
                raise Fail("OP_CHECKSEQUENCEVERIFY past age 0")
    else:
        raise Fail(f"opcode {opcode:#04x} is not checked")


def digest(opcode: int, data: bytes) -> bytes:
    if opcode == OP_RIPEMD160:
        return wire.ripemd160(data)
    if opcode == OP_SHA256:
        return hashlib.sha256(data).digest()
    if opcode == OP_HASH160:
        return wire.hash160(data)
    return wire.sha256d(data)


def check_encoding(key: bytes, witness: bool) -> None:
    """STRICTENC: Fail unless key is laid out as a SEC 1 public key,
    compressed in a witness script."""
    if len(key) == 33 and key[0] in (2, 3):
        return
    if witness:
        raise Fail("a witness script takes compressed keys alone")
    if len(key) != 65 or key[0] != 4:
        raise Fail("STRICTENC")


def multisig(stack: list[bytes], script: bytes, checksig: CheckSig, witness: bool) -> bool:
    """OP_CHECKMULTISIG: m of the n keys sign, the signatures in the order
    of their keys; NULLDUMMY and NULLFAIL. Keys are read last first, and one
    past the last signature's is never read."""
    count = read_number(stack.pop())
    if not 0 <= count <= MAX_MULTISIG_KEYS:
        raise Fail("too many keys")
    keys = [stack.pop() for _ in range(count)]
    needed = read_number(stack.pop())
    if not 0 <= needed <= count:
        raise Fail("more signatures than keys")
    signatures = [stack.pop() for _ in range(needed)]
    if stack.pop() != b"":
        raise Fail("NULLDUMMY")
    held = 0
    for at, key in enumerate(keys):
        if held == needed or needed - held > count - at:
            break
        check_encoding(key, witness)
        if signatures[held] and checksig(signatures[held], key, script):
            held += 1
    if held < needed and any(signatures):
        raise Fail("NULLFAIL")
    return held == needed
