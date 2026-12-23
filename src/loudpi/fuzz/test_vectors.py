"""Fuzz Test Vectors: test vectors in, the answers of a Fuzz client graded out.

The format is "The Format" of the Fuzz text's test vectors
(https://cassius66.com/posts/fuzz/test-vectors.md), and test-vectors.json beside it holds the
test vectors; the package ships that file, and this repo's tests pin both. load() reads the
file into typed values and refuses one that does not keep the format: the
three shapes of a test vector (a situation, a request, or a situation and a
request), the offered files, the fourteen questions and wrong-tip.

grade() asks a Fuzz client each question a test vector holds and returns each
answer that differs. A Fuzz client answers a question when it has the method
of that name, as the protocols below write it. It may lack a method only where
the text lets it skip (Definitions And Test Vectors, Conformance And Test Vectors,
https://cassius66.com/posts/definitions_and_test_vectors/#conformance):
the three publication list questions together, or builds, address_record,
publish, claim or is_the_file, each alone. skips() names those; any other
question with no method is a miss. Nothing here computes an answer.
"""

import json
import re
from collections import Counter
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from . import _fuzz as fuzz
from .model.values import FuzzError

HEX64 = re.compile(r"[0-9a-f]{64}")
HEX = re.compile(r"(?:[0-9a-f]{2})+")
BYTES = re.compile(r"(?:[0-9a-f]{2})*")
COORDINATE = re.compile(r"(0|[1-9][0-9]{0,4}):([0-9a-f]{64}):(.*)", re.DOTALL)
WRONG_TIP: Literal["wrong-tip"] = "wrong-tip"
# What a Miss holds as the answer to a question the client has no method for.
NO_METHOD = "no method"
type WrongTip = Literal["wrong-tip"]
# An output of a transaction built: ("fuzz", key) for a Fuzz output naming
# key, (sats, script) or ("op_return", data), the hex in lowercase.
type Output = tuple[str, str] | tuple[int, str]
# An output spent or paid: (script, sats).
type Spend = tuple[str, int]


class TestVectorsError(FuzzError, ValueError):
    """The file does not keep the test vectors' format."""


@dataclass(frozen=True)
class Kinds:
    """The kind number of each Nostr event type Fuzz adds."""

    address_record: int
    publication: int
    patron_proof: int


@dataclass(frozen=True)
class Prevout:
    """The output an input spends: its script in hex and its sats."""

    script: str
    sats: int


@dataclass(frozen=True)
class Transaction:
    hex: str
    prevouts: tuple[Prevout, ...]


@dataclass(frozen=True)
class Block:
    hash: str
    prev: str
    txids: tuple[str, ...]


@dataclass(frozen=True)
class Chain:
    tip: str
    blocks: tuple[Block, ...]


@dataclass(frozen=True)
class File:
    """Bytes offered for a file's hash, under a label the answers name."""

    label: str
    hash: str
    bytes: bytes


@dataclass(frozen=True)
class Situation:
    """What one Fuzz client has seen. Events stay as their JSON, since an event
    whose id or signature does not hold is in the situation and counts for
    nothing."""

    kinds: Kinds
    events: tuple[Mapping[str, object], ...]
    transactions: tuple[Transaction, ...]
    chain: Chain
    files: tuple[File, ...] = ()


@dataclass(frozen=True)
class Payment:
    """A transaction asked for that pays in a key's name."""

    name: str
    pay: tuple[Spend, ...]
    inputs: tuple[Spend, ...]
    change: str


@dataclass(frozen=True)
class Request:
    """What a building test vector asks a Fuzz client to build: one of an
    address record (a Nostr key, a Bitcoin address and the signature its
    wallet gives for that key), a publication of a file's hash, a patron
    proof of a txid, or a payment."""

    address_record: tuple[str, str, str] | None = None
    publish: str | None = None
    claim: str | None = None
    payment: Payment | None = None


@dataclass(frozen=True)
class Template:
    """An event a Fuzz client asks a Nostr key to sign, before it is signed."""

    kind: int
    tags: tuple[tuple[str, ...], ...]
    content: str


@dataclass(frozen=True)
class ProofAsk:
    key: str
    txid: str
    counts: bool | WrongTip


@dataclass(frozen=True)
class Answers:
    """The answers a test vector holds; a question it does not hold is empty."""

    is_publisher: Mapping[str, bool] = field(default_factory=dict)
    patrons_of: Mapping[str, Mapping[str, int] | WrongTip] = field(default_factory=dict)
    publishers_of: Mapping[str, Mapping[str, int] | WrongTip] = field(default_factory=dict)
    is_withdrawn: Mapping[str, bool] = field(default_factory=dict)
    proof_counts: tuple[ProofAsk, ...] = ()
    is_publication_list: Mapping[str, bool] = field(default_factory=dict)
    items: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    stops: WrongTip | None = None
    is_the_file: Mapping[str, bool] = field(default_factory=dict)
    address_record: Template | None = None
    publish: Template | None = None
    claim: Template | None = None
    builds: tuple[Output, ...] | None = None

    def asked(self) -> tuple[str, ...]:
        """The questions the test vector holds, in the order of QUESTIONS."""
        return tuple(q for q in QUESTIONS if self.count(q))

    def count(self, question: str) -> int:
        """How many answers to question the test vector holds."""
        given: object = getattr(self, question)
        if given is None:
            return 0
        if isinstance(given, (Mapping, tuple)) and question != "builds":
            return len(given)
        return 1

    def asks(self) -> int:
        """How many answers the test vector holds."""
        return sum(self.count(q) for q in QUESTIONS)


@dataclass(frozen=True)
class Vector:
    id: str
    about: str
    situation: Situation | None
    request: Request | None
    answers: Answers


@dataclass(frozen=True)
class TestVectors:
    version: str
    kinds: Kinds
    vectors: tuple[Vector, ...]


# A Fuzz client: one protocol per question, so a client answers the
# questions it has methods for. Each reading question is asked of the client
# made for one situation; each building question is asked with the request.


@runtime_checkable
class IsPublisher(Protocol):
    def is_publisher(self, key: str) -> bool: ...


@runtime_checkable
class PatronsOf(Protocol):
    def patrons_of(self, key: str) -> Mapping[str, int] | WrongTip: ...


@runtime_checkable
class PublishersOf(Protocol):
    def publishers_of(self, key: str) -> Mapping[str, int] | WrongTip: ...


@runtime_checkable
class IsWithdrawn(Protocol):
    def is_withdrawn(self, coordinate: str) -> bool: ...


@runtime_checkable
class ProofCounts(Protocol):
    def proof_counts(self, key: str, txid: str) -> bool | WrongTip: ...


@runtime_checkable
class IsPublicationList(Protocol):
    def is_publication_list(self, coordinate: str) -> bool: ...


@runtime_checkable
class Items(Protocol):
    def items(self, coordinate: str) -> Sequence[str]: ...


@runtime_checkable
class Stops(Protocol):
    def stops(self) -> WrongTip | None: ...


@runtime_checkable
class IsTheFile(Protocol):
    def is_the_file(self, label: str) -> bool: ...


@runtime_checkable
class AddressRecord(Protocol):
    def address_record(self, key: str, address: str, signature: str) -> Template: ...


@runtime_checkable
class Publish(Protocol):
    def publish(self, file_hash: str) -> Template: ...


@runtime_checkable
class Claim(Protocol):
    def claim(self, txid: str) -> Template: ...


@runtime_checkable
class Builds(Protocol):
    def builds(self, payment: Payment) -> Collection[Output]:
        """The outputs of the transaction built for payment. The change output,
        to payment.change, may be among them and is left out when graded, as
        the fee is, which no output holds."""
        ...


@dataclass(frozen=True)
class Question:
    """One question of the format's table: the protocol of a client that
    answers it, what the test vector must hold for it to be asked (a
    situation, or the field of Request it is asked with), the group the text
    lets a client skip together, if any, and whether it reads the chain."""

    name: str
    asked_by: type
    needs: str
    skip: str | None = None
    chain: bool = False


# The questions of the format, in the order of its table: the one list.
TABLE = (
    Question("is_publisher", IsPublisher, "situation"),
    Question("patrons_of", PatronsOf, "situation", chain=True),
    Question("publishers_of", PublishersOf, "situation", chain=True),
    Question("is_withdrawn", IsWithdrawn, "situation"),
    Question("proof_counts", ProofCounts, "situation", chain=True),
    Question("is_publication_list", IsPublicationList, "situation", "publication lists"),
    Question("items", Items, "situation", "publication lists"),
    Question("stops", Stops, "situation"),
    Question("is_the_file", IsTheFile, "situation", "files"),
    Question("address_record", AddressRecord, "address_record", "address records"),
    Question("publish", Publish, "publish", "publications"),
    Question("claim", Claim, "claim", "patron proofs"),
    Question("builds", Builds, "payment", "payments"),
)
QUESTIONS = tuple(question.name for question in TABLE)
BY_NAME = {question.name: question for question in TABLE}
# The answers that read the chain: each may be wrong-tip, and each is when
# stops is.
CHAIN = tuple(question.name for question in TABLE if question.chain)
# The kinds the text fixes, written once, in loudpi.fuzz._fuzz.
FIXED = Kinds(
    address_record=fuzz.ADDRESS_KIND,
    publication=fuzz.PUBLICATION_KIND,
    patron_proof=fuzz.PATRON_PROOF_KIND,
)


@dataclass(frozen=True)
class Miss:
    """One answer of a Fuzz client that differs from the test vector's."""

    vector: str
    question: str
    ask: str
    expected: object
    got: object


# Reading the file.


def obj(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise TestVectorsError(f"{where}: not an object")
    return value


def fields(
    value: object, where: str, names: Collection[str], optional: Collection[str] = ()
) -> dict[str, object]:
    found = obj(value, where)
    if not set(names) <= set(found) <= set(names) | set(optional):
        raise TestVectorsError(f"{where}: fields {sorted(found)}, not {sorted(names)}")
    return found


def array(value: object, where: str) -> list[object]:
    if not isinstance(value, list):
        raise TestVectorsError(f"{where}: not an array")
    return value


def text(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise TestVectorsError(f"{where}: not a string")
    return value


def matching(value: object, where: str, pattern: re.Pattern[str]) -> str:
    found = text(value, where)
    if not pattern.fullmatch(found):
        raise TestVectorsError(f"{where}: {found!r} is not {pattern.pattern}")
    return found


def count(value: object, where: str, least: int = 0) -> int:
    if type(value) is not int or value < least:
        raise TestVectorsError(f"{where}: not a whole number of at least {least}")
    return value


def truth(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise TestVectorsError(f"{where}: not true or false")
    return value


def coordinate(value: object, where: str) -> str:
    return matching(value, where, COORDINATE)


def key64(value: object, where: str) -> str:
    return matching(value, where, HEX64)


def pair(value: object, where: str) -> tuple[object, object]:
    found = array(value, where)
    if len(found) != 2:
        raise TestVectorsError(f"{where}: not a pair")
    return found[0], found[1]


def spend(value: object, where: str) -> Spend:
    script, sats = pair(value, where)
    return matching(script, f"{where}[0]", HEX), count(sats, f"{where}[1]")


def spends(value: object, where: str) -> tuple[Spend, ...]:
    return tuple(spend(item, f"{where}[{n}]") for n, item in enumerate(array(value, where)))


def output(value: object, where: str) -> Output:
    """One output of a transaction built: ["fuzz", key], [sats, script] or
    ["op_return", data]."""
    first, second = pair(value, where)
    if first == "fuzz":
        return "fuzz", key64(second, f"{where}[1]")
    if first == "op_return":
        return "op_return", matching(second, f"{where}[1]", BYTES)
    if type(first) is int:
        return count(first, f"{where}[0]"), matching(second, f"{where}[1]", HEX)
    raise TestVectorsError(f"{where}: not an output")


def outputs(value: object, where: str) -> tuple[Output, ...]:
    return tuple(output(item, f"{where}[{n}]") for n, item in enumerate(array(value, where)))


def kinds_of(value: object) -> Kinds:
    """The kinds of the file, which must be the numbers the text fixes."""
    found = fields(value, "kinds", ("address_record", "publication", "patron_proof"))
    kinds = Kinds(
        address_record=count(found["address_record"], "kinds.address_record"),
        publication=count(found["publication"], "kinds.publication"),
        patron_proof=count(found["patron_proof"], "kinds.patron_proof"),
    )
    if kinds != FIXED:
        raise TestVectorsError(f"kinds: {kinds}, not the numbers the text fixes, {FIXED}")
    return kinds


def transaction_of(value: object, where: str) -> Transaction:
    found = fields(value, where, ("hex", "prevouts"))
    prevouts = []
    for n, item in enumerate(array(found["prevouts"], f"{where}.prevouts")):
        at = f"{where}.prevouts[{n}]"
        spent = fields(item, at, ("script", "sats"))
        prevouts.append(
            Prevout(
                script=matching(spent["script"], f"{at}.script", HEX),
                sats=count(spent["sats"], f"{at}.sats"),
            )
        )
    return Transaction(hex=matching(found["hex"], f"{where}.hex", HEX), prevouts=tuple(prevouts))


def chain_of(value: object, where: str) -> Chain:
    found = fields(value, where, ("tip", "blocks"))
    blocks = []
    for n, item in enumerate(array(found["blocks"], f"{where}.blocks")):
        at = f"{where}.blocks[{n}]"
        block = fields(item, at, ("hash", "prev", "txids"))
        txids = array(block["txids"], f"{at}.txids")
        blocks.append(
            Block(
                hash=key64(block["hash"], f"{at}.hash"),
                prev=key64(block["prev"], f"{at}.prev"),
                txids=tuple(key64(t, f"{at}.txids") for t in txids),
            )
        )
    return Chain(tip=key64(found["tip"], f"{where}.tip"), blocks=tuple(blocks))


def file_of(value: object, where: str) -> File:
    found = fields(value, where, ("label", "hash", "bytes"))
    return File(
        label=text(found["label"], f"{where}.label"),
        hash=key64(found["hash"], f"{where}.hash"),
        bytes=bytes.fromhex(matching(found["bytes"], f"{where}.bytes", BYTES)),
    )


def situation_of(value: object, where: str, kinds: Kinds) -> Situation:
    found = fields(value, where, ("events", "transactions", "chain", "files"))
    events = tuple(
        obj(e, f"{where}.events[{n}]")
        for n, e in enumerate(array(found["events"], f"{where}.events"))
    )
    transactions = tuple(
        transaction_of(t, f"{where}.transactions[{n}]")
        for n, t in enumerate(array(found["transactions"], f"{where}.transactions"))
    )
    files = tuple(
        file_of(f, f"{where}.files[{n}]")
        for n, f in enumerate(array(found["files"], f"{where}.files"))
    )
    labels = [f.label for f in files]
    if len(labels) != len(set(labels)):
        raise TestVectorsError(f"{where}.files: a label used twice")
    return Situation(kinds, events, transactions, chain_of(found["chain"], f"{where}.chain"), files)


PAYMENT = ("name", "pay", "inputs", "change")


def request_of(value: object, where: str) -> Request:
    found = obj(value, where)
    if set(found) == {"address_record"}:
        at = f"{where}.address_record"
        given = array(found["address_record"], at)
        if len(given) != 3:
            raise TestVectorsError(f"{at}: not a key, an address and a signature")
        return Request(
            address_record=(
                key64(given[0], f"{at}[0]"),
                text(given[1], f"{at}[1]"),
                text(given[2], f"{at}[2]"),
            )
        )
    if set(found) == {"publish"}:
        return Request(publish=key64(found["publish"], f"{where}.publish"))
    if set(found) == {"claim"}:
        return Request(claim=key64(found["claim"], f"{where}.claim"))
    found = fields(value, where, PAYMENT)
    return Request(
        payment=Payment(
            name=key64(found["name"], f"{where}.name"),
            pay=spends(found["pay"], f"{where}.pay"),
            inputs=spends(found["inputs"], f"{where}.inputs"),
            change=matching(found["change"], f"{where}.change", HEX),
        )
    )


def template_of(value: object, where: str) -> Template:
    found = fields(value, where, ("kind", "tags", "content"))
    tags = []
    for n, tag in enumerate(array(found["tags"], f"{where}.tags")):
        at = f"{where}.tags[{n}]"
        tags.append(tuple(text(item, at) for item in array(tag, at)))
    return Template(
        kind=count(found["kind"], f"{where}.kind"),
        tags=tuple(tags),
        content=text(found["content"], f"{where}.content"),
    )


def sats_by_key(value: object, where: str) -> Mapping[str, int] | WrongTip:
    if value == WRONG_TIP:
        return WRONG_TIP
    found = obj(value, where)
    for key in found:
        key64(key, f"{where} key")
    # The patron table holds only the keys with sats above zero.
    return {key: count(sats, f"{where}.{key}", least=1) for key, sats in found.items()}


def answers_of(value: object, where: str) -> Answers:
    found = obj(value, where)
    unknown = set(found) - set(QUESTIONS)
    if unknown:
        raise TestVectorsError(f"{where}: no question {sorted(unknown)}")

    def keyed(name: str, check: Callable[[object, str], str]) -> list[tuple[str, object]]:
        given = obj(found.get(name, {}), f"{where}.{name}")
        return [(check(k, f"{where}.{name} key"), v) for k, v in given.items()]

    def label(value: object, at: str) -> str:
        return text(value, at)

    proofs = []
    for n, item in enumerate(array(found.get("proof_counts", []), f"{where}.proof_counts")):
        at = f"{where}.proof_counts[{n}]"
        proof = fields(item, at, ("key", "txid", "counts"))
        counts = proof["counts"]
        proofs.append(
            ProofAsk(
                key=key64(proof["key"], f"{at}.key"),
                txid=key64(proof["txid"], f"{at}.txid"),
                counts=WRONG_TIP if counts == WRONG_TIP else truth(counts, f"{at}.counts"),
            )
        )

    def listed(v: object, at: str) -> tuple[str, ...]:
        return tuple(coordinate(c, at) for c in array(v, at))

    stops: WrongTip | None = None
    if "stops" in found:
        if found["stops"] != WRONG_TIP:
            raise TestVectorsError(f"{where}.stops: not {WRONG_TIP!r}")
        stops = WRONG_TIP

    record: Template | None = None
    if "address_record" in found:
        record = template_of(found["address_record"], f"{where}.address_record")

    return Answers(
        is_publisher={
            k: truth(v, f"{where}.is_publisher.{k}") for k, v in keyed("is_publisher", key64)
        },
        patrons_of={
            k: sats_by_key(v, f"{where}.patrons_of.{k}") for k, v in keyed("patrons_of", key64)
        },
        publishers_of={
            k: sats_by_key(v, f"{where}.publishers_of.{k}")
            for k, v in keyed("publishers_of", key64)
        },
        is_withdrawn={
            k: truth(v, f"{where}.is_withdrawn.{k}") for k, v in keyed("is_withdrawn", coordinate)
        },
        proof_counts=tuple(proofs),
        is_publication_list={
            k: truth(v, f"{where}.is_publication_list.{k}")
            for k, v in keyed("is_publication_list", coordinate)
        },
        items={k: listed(v, f"{where}.items.{k}") for k, v in keyed("items", coordinate)},
        stops=stops,
        is_the_file={
            k: truth(v, f"{where}.is_the_file.{k}") for k, v in keyed("is_the_file", label)
        },
        address_record=record,
        publish=template_of(found["publish"], f"{where}.publish") if "publish" in found else None,
        claim=template_of(found["claim"], f"{where}.claim") if "claim" in found else None,
        builds=outputs(found["builds"], f"{where}.builds") if "builds" in found else None,
    )


def chain_answers(answers: Answers) -> list[object]:
    """Every answer that reads the chain."""
    found: list[object] = []
    for name in CHAIN:
        given: object = getattr(answers, name)
        if isinstance(given, tuple):
            found += [proof.counts for proof in given]
        elif isinstance(given, Mapping):
            found += list(given.values())
    return found


def check_vector(vector: Vector, where: str) -> None:
    """Refuse a test vector whose answers do not fit what it holds."""
    answers = vector.answers
    request = vector.request or Request()
    for name in answers.asked():
        needs = BY_NAME[name].needs
        if needs == "situation":
            if vector.situation is None:
                raise TestVectorsError(f"{where}: {name} asked with no situation")
        elif getattr(request, needs) is None:
            raise TestVectorsError(f"{where}: {name} asked with no request for it")
    if vector.situation is not None:
        offered = {f.label for f in vector.situation.files}
        unknown = set(answers.is_the_file) - offered
        if unknown:
            raise TestVectorsError(
                f"{where}.answers.is_the_file: no file {sorted(unknown)} offered"
            )
    # A chain answer may be wrong-tip without stops asked; when stops is
    # asked, every chain answer is wrong-tip.
    if answers.stops is not None and any(a != WRONG_TIP for a in chain_answers(answers)):
        raise TestVectorsError(f"{where}: stops is wrong-tip but a chain answer is not")


SHAPES = (
    {"id", "about", "situation", "answers"},
    {"id", "about", "request", "answers"},
)


def parse(value: object) -> TestVectors:
    """The test vectors in value, the JSON of a test-vectors.json, or TestVectorsError."""
    found = fields(value, "test vectors file", ("version", "kinds", "vectors"))
    kinds = kinds_of(found["kinds"])
    vectors = []
    for n, item in enumerate(array(found["vectors"], "vectors")):
        at = f"vectors[{n}]"
        vector = obj(item, at)
        if set(vector) not in SHAPES:
            raise TestVectorsError(f"{at}: fields {sorted(vector)}, not a test vector's")
        parsed = Vector(
            id=text(vector["id"], f"{at}.id"),
            about=text(vector["about"], f"{at}.about"),
            situation=(
                situation_of(vector["situation"], f"{at}.situation", kinds)
                if "situation" in vector
                else None
            ),
            request=request_of(vector["request"], f"{at}.request") if "request" in vector else None,
            answers=answers_of(vector["answers"], f"{at}.answers"),
        )
        check_vector(parsed, at)
        vectors.append(parsed)
    ids = [vector.id for vector in vectors]
    if len(ids) != len(set(ids)):
        raise TestVectorsError("vectors: an id used twice")
    return TestVectors(
        version=text(found["version"], "version"), kinds=kinds, vectors=tuple(vectors)
    )


def load(path: Path) -> TestVectors:
    """The test vectors in the file at path, or TestVectorsError."""
    try:
        value: object = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise TestVectorsError(f"{path.name}: not JSON: {error}") from error
    return parse(value)


# Grading a Fuzz client.


def answered(client: object) -> frozenset[str]:
    """The questions client has a method for."""
    return frozenset(q.name for q in TABLE if isinstance(client, q.asked_by))


def skipped(question: Question, found: Collection[str]) -> bool:
    """Definitions And Test Vectors, Conformance And Test Vectors lets a client with the methods
    found skip question: it is of a group the client answers no question of."""
    group = question.skip
    return group is not None and not any(q.name in found for q in TABLE if q.skip == group)


def skips(vector: Vector, client: object) -> list[str]:
    """The questions vector holds that client may skip by Definitions And Test Vectors,
    Conformance And Test Vectors, so is not asked."""
    found = answered(client)
    return [name for name in vector.answers.asked() if skipped(BY_NAME[name], found)]


# The prefixes of a bip322 tag's signature (Fuzz Publishing, The Bitcoin Address Signs: BIP-322).
SIGNATURE_PREFIXES = ("smp", "ful", "pof")


def values(template: Template, name: str) -> list[str]:
    """The values of the event's tags named name, in tag order, the empty
    string for a tag with none."""
    return [tag[1] if len(tag) > 1 else "" for tag in template.tags if tag and tag[0] == name]


def address_read(address: str) -> str:
    """A Bitcoin address as the text reads it: bech32 in either case is one."""
    return address.lower() if address.lower().startswith("bc1") else address


def signature_read(signature: str, address: str) -> tuple[str, str]:
    """A bip322 tag's signature as the text reads it: its form and body. With
    no prefix it is Legacy on a P2PKH Bitcoin address and simple otherwise."""
    if signature[:3] in SIGNATURE_PREFIXES:
        return signature[:3], signature[3:]
    return ("legacy" if address.startswith("1") else "smp"), signature


def reading(question: str, template: Template) -> object:
    """What the text reads of an address record (its kind, its bitcoin tags
    and its bip322 tags), a publication or a patron proof (its kind and its
    d tags). Content and every other tag are not read."""
    if question in ("claim", "publish"):
        return template.kind, values(template, "d")
    bitcoin = values(template, "bitcoin")
    address = bitcoin[0] if len(bitcoin) == 1 else ""
    signatures = [signature_read(s, address) for s in values(template, "bip322")]
    return template.kind, [address_read(a) for a in bitcoin], signatures


def reads_as(question: str, expected: Template, got: Template) -> bool:
    """got is read as the event expected is: the publication, address record
    or patron proof asked for."""
    return reading(question, got) == reading(question, expected)


def asked_of(output: Output, payment: Payment) -> Output | None:
    """What the grade reads of one output built for payment: a Fuzz output as
    ("fuzz", key) whatever its sats, a payment as it is, and None for the
    change, or an OP_RETURN output that is not a Fuzz output, which are not
    asked."""
    first, second = output
    if first == "fuzz":
        return output
    if first == "op_return":
        return None
    named = fuzz.decode(second)
    if named is not None:
        return ("fuzz", named)
    if second.startswith("6a") or second == payment.change:
        return None
    return output


def grade(vector: Vector, read: Callable[[Situation | None], object]) -> list[Miss]:
    """Each answer of the Fuzz client read(situation) that differs from the
    test vector's, and one Miss of NO_METHOD for each question asked that the
    client has no method for and may not skip. Sats compare by key, items in
    order, the outputs built in any order, the payments and the one Fuzz
    output naming the key, change, fee and other OP_RETURN outputs left
    out, and a publication, address record or patron proof by how the text
    reads it."""
    client = read(vector.situation)
    answers = vector.answers
    request = vector.request or Request()
    misses: list[Miss] = []

    def check(question: str, ask: str, expected: object, got: object) -> None:
        if expected != got:
            misses.append(Miss(vector.id, question, ask, expected, got))

    def sats(got: Mapping[str, int] | WrongTip) -> object:
        return got if got == WRONG_TIP else dict(got)

    if isinstance(client, IsPublisher):
        for key, truth_ in answers.is_publisher.items():
            check("is_publisher", key, truth_, client.is_publisher(key))
    if isinstance(client, PatronsOf):
        for key, table in answers.patrons_of.items():
            check("patrons_of", key, sats(table), sats(client.patrons_of(key)))
    if isinstance(client, PublishersOf):
        for key, table in answers.publishers_of.items():
            check("publishers_of", key, sats(table), sats(client.publishers_of(key)))
    if isinstance(client, IsWithdrawn):
        for at, truth_ in answers.is_withdrawn.items():
            check("is_withdrawn", at, truth_, client.is_withdrawn(at))
    if isinstance(client, ProofCounts):
        for proof in answers.proof_counts:
            ask = f"{proof.key} {proof.txid}"
            check("proof_counts", ask, proof.counts, client.proof_counts(proof.key, proof.txid))
    if isinstance(client, IsPublicationList):
        for at, truth_ in answers.is_publication_list.items():
            check("is_publication_list", at, truth_, client.is_publication_list(at))
    if isinstance(client, Items):
        for at, listed in answers.items.items():
            check("items", at, listed, tuple(client.items(at)))
    if isinstance(client, Stops) and answers.stops is not None:
        check("stops", "", answers.stops, client.stops())
    if isinstance(client, IsTheFile):
        for label, truth_ in answers.is_the_file.items():
            check("is_the_file", label, truth_, client.is_the_file(label))
    if isinstance(client, AddressRecord) and answers.address_record is not None:
        assert request.address_record is not None
        key, address, signature = request.address_record
        record = client.address_record(key, address, signature)
        if not reads_as("address_record", answers.address_record, record):
            misses.append(
                Miss(vector.id, "address_record", address, answers.address_record, record)
            )
    if isinstance(client, Publish) and answers.publish is not None:
        assert request.publish is not None
        published = client.publish(request.publish)
        if not reads_as("publish", answers.publish, published):
            misses.append(Miss(vector.id, "publish", request.publish, answers.publish, published))
    if isinstance(client, Claim) and answers.claim is not None:
        assert request.claim is not None
        claimed = client.claim(request.claim)
        if not reads_as("claim", answers.claim, claimed):
            misses.append(Miss(vector.id, "claim", request.claim, answers.claim, claimed))
    if isinstance(client, Builds) and answers.builds is not None:
        assert request.payment is not None
        payment = request.payment
        kept = (asked_of(o, payment) for o in client.builds(payment))
        built: Counter[Output] = Counter(o for o in kept if o is not None)
        if built != Counter(answers.builds):
            misses.append(Miss(vector.id, "builds", payment.name, answers.builds, list(built)))
    found = answered(client)
    for name in answers.asked():
        if name not in found and not skipped(BY_NAME[name], found):
            misses.append(Miss(vector.id, name, "", getattr(answers, name), NO_METHOD))
    return sorted(misses, key=lambda miss: QUESTIONS.index(miss.question))
