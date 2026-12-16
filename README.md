# loudpi-fuzz

Speaks Fuzz 3.0.0

## Why

Fuzz records patronage on Bitcoin: a payment names its patron with one
OP_RETURN output, and Nostr events say which Bitcoin address a publisher owns
and which transactions a patron claims. Anyone can rebuild a publisher's
patrons from the chain and the events, with no app in between. The Fuzz text
(<https://cassius66.com/posts/fuzz/>) says how, and its test vectors are the
worked examples any Fuzz client can sit. loudpi-fuzz is a Python library that reads
and writes Fuzz, one Fuzz client's core: a typed model that answers the test vectors,
the decoder of the Fuzz output, the writers of a payment and of the events a
key signs, and one client each for the chain, relays and Blossom servers.

## Setup

Python 3.14 and [uv](https://docs.astral.sh/uv/). The tests read the Fuzz
text's test vectors from a copy pinned in `tests/test-vectors/`, so a plain clone runs them:

```bash
git clone https://github.com/loudpi/fuzz
cd fuzz
uv sync
uv run python -m unittest discover -s tests -t .
uv run ruff check && uv run ruff format --check && uv run mypy
```

This is version 0.2.0, imported as `from loudpi import fuzz`. Another
project installs it from PyPI, with no extras: the library stands on
nostr-sdk and bdkpython, plain dependencies:

```bash
uv add loudpi-fuzz
pip install loudpi-fuzz
```

The version is the library's own, MAJOR.MINOR.PATCH from 0.1.0, and before
1.0.0 a new minor may break the API. A new major of Fuzz always brings a new
major of the library; a new major of the library says nothing about Fuzz.
`fuzz.FUZZ_VERSION` names the Fuzz the library speaks. To build on one
Fuzz, pin a range from this table, which also counts the 126 test vectors of
that Fuzz: those the library passes, those it fails, and those it is
not asked, since it does not yet play their role
([Definitions And Test Vectors, Conformance And Test Vectors](https://cassius66.com/posts/definitions_and_test_vectors/#conformance)):

| loudpi-fuzz | Fuzz | Passed | Failed | Not asked |
|---|---|---|---|---|
| `>=0.1,<0.2` | 3.0.0 | 126 | 0 | 0 |
| `>=0.2,<0.3` | 3.0.0 | 126 | 0 | 0 |

## Usage

A throwaway key on signet, made on the spot: a file uploaded to Blossom,
its publication sent, and the publisher read back.

```python
import secrets

from loudpi import fuzz
from loudpi.fuzz.model import terms

signer = fuzz.NsecSigner(secrets.token_hex(32))  # a throwaway key, gone at exit
client = fuzz.Client(
    chain="signet",
    chain_server=fuzz.Esplora("https://mempool.space/signet/api"),
    read_relays=["wss://relay.example"],
    write_relays=["wss://relay.example"],
    blossom_servers=["https://blossom.example"],
)
uploaded = client.blossom.upload(b"a file", signer)
outcomes = client.publish(fuzz.drafts.publication(uploaded.file), signer)
reading = client.read(publishers=[signer.key])
patrons = terms.patrons_of(reading.view, signer.key)
data = client.blossom.download(uploaded.file)  # checked against its hash
```

`fuzz.Client` reads a chain server only once its first block is that of the
Bitcoin network named, and mainnet only with `live=True`; a broadcast to
mainnet is refused without it, by the client and by `fuzz.Esplora` itself.
It trusts its one chain server for transactions, spent outputs, the tip and
the best chain, and checks only its genesis. It sends to its write relays
and the relays a call names, never to a relay an event names. A read
through `Relays.query` takes at most a cap of events per filter and relay.
A `Filter` refuses an id that is not 64 lowercase hex characters, a `since`
or `until` below zero, and a `limit` below one.
It answers a `RelayAnswer`: its events, the write relays asked for each
outbox key, and one `RelayReport` per relay tried. A report says whether the
relay sent EOSE, whether it hit the cap, its error, and the ids of the events
it sent. A relay that sent CLOSED, with any reason, or no EOSE in time, or
that hit the cap, is missed, in the answer and in `Reading.missed`. A store
that keeps events can fill the same report. Each call is
sync and keeps nothing once it returns. The library logs to a
`logging.NullHandler` until the program adds a handler of its own.

A `ChainSource` reads a Bitcoin address's `History` whole, or its `Head`,
the newest part: `fuzz.Esplora` reads chain pages, newest first, until a
full page holds a confirmed transaction of a kept `History`.
`ports.kept_up` brings the kept history up to date with the head, and
marks it not complete when it may lack a transaction. A reorg that reaches
the height of the oldest transaction the head read shows only when the
history is read whole again.

Every relay, Blossom server and bunker relay passes the host guard first:
a public host, or a loopback one with `loopback=True`. The guard is the
library's own check before nostr-sdk is given a URL, not a slot a program
fills (`admit=`): nostr-sdk calls a Python admit policy from its own
threads, which have no event loop, and a guard a program may leave out
would not hold for every connection. nostr-sdk resolves a name again
itself, so an answer can change between the check and the connect.

The library signs only through what the caller passes in per call: a
`fuzz.Signer` for Nostr events (`fuzz.NsecSigner`, with `from_ncryptsec`, or
`fuzz.BunkerSigner` for a NIP-46 bunker) and a `fuzz.Wallet` for Bitcoin
(`fuzz.WifWallet`). It keeps no key: each adapter's repr shows the public
key alone, and pickling one is refused. `fuzz.key`, `fuzz.coordinate`,
`fuzz.bitcoin_address` and the other parsers refuse what they cannot read,
and never echo a secret key.

`fuzz.nip19` writes and reads the text NIP-19 shows a key or an event as:
`npub()` and `from_npub()` for a key, `note()` and `from_note()` for an
event id, and `nprofile()`, `nevent()` and `naddr()`, with `from_nprofile()`,
`from_nevent()` and `from_naddr()`, for an `Nprofile`, an `Nevent` and an
`Naddr`, which add the relays where each is more likely found. A text that is
not the form asked, or longer than `nip19.LONGEST`, the 1023 characters
nostr-sdk reads and writes, raises `fuzz.RefusedError`, and so does a value
whose text would be longer. It reads no nsec: the library holds no key.

A Fuzz client sits the test vectors through `loudpi.fuzz.test_vectors`: `load()`
reads a `test-vectors.json`, and `grade()` asks the client each question a test vector holds
and returns each answer that differs. A client may lack a method only for the
questions Definitions And Test Vectors, Conformance And Test Vectors lets it
skip, which `skips()` names. From the
root of a clone:

```python
from pathlib import Path
from loudpi.fuzz import test_vectors
from loudpi.fuzz.model.client import Client

for vector in test_vectors.load(Path("tests/test-vectors/test-vectors.json")).vectors:
    print(
        vector.id,
        test_vectors.grade(vector, Client),
        test_vectors.skips(vector, Client(vector.situation)),
    )
```

`Client`, the model sitting the test vectors, answers every reading question,
checks the bytes offered for a file's hash, and drafts the events a key is
asked to sign and the payments it is asked to make through
`loudpi.fuzz.drafts`. It passes all 126 of the text's test vectors, as the
table above says.

## Structure

- `src/loudpi/fuzz/`: the pure core, and the adapters beside it.
  `src/loudpi/` has no `__init__.py`, so `loudpi` is a namespace package that
  other packages can add modules to. `__init__.py` holds `FUZZ_VERSION` and
  the public names. Among them are the Fuzz kinds and the Fuzz output,
  from `_fuzz.py`: `ADDRESS_KIND`, `PUBLICATION_KIND`, `PATRON_PROOF_KIND`,
  `KINDS`, `VECTORS` (the decoder vectors), `patron`, `encode` and
  `payload`; and the reads of relay lists, from `adapters/_outbox.py`:
  `RELAY_LIST`, `INBOX`, `outboxes`, `inboxes`, `write_relays`,
  `read_relays` and `inbox_relays`. `timestamps.py` reads NIP-03 proofs:
  `read`, `check`, `Proof`, `Attestation`, `Stamp` and `ProofError`. `client.py` holds `fuzz.Client`, and `ports.py` the
  shapes each of its slots takes: `ChainSource`, `Relays`, `BlobStore`,
  `Signer` and `Wallet`, and `Store`, the kept mode's slot, which holds
  its events. `keep.py` holds the rules each store keeps events by, under its
  `Caps`; `memory.py` holds `MemoryStore`, and `file.py` holds `FileStore`,
  the same rules in one `sqlite3` file that holds its events across a
  restart. `kept.py` holds `fuzz.Kept`, the kept mode beside a
  `fuzz.Client`: it follows on relays what a read of the keys and sets a
  program names asks, keeps it in a `Store`, and answers `kept.client`'s
  reads from it, the values it does not follow read live. `kept_chain.py`
  holds `kept.chain`, which keeps the tip, the followed histories, the
  proven transactions and which of their blocks are on the best chain,
  and passes every other chain call to the chain server. `network.py`
  holds each network's first block and the forms of a relay URL and an
  Esplora URL. The core: `model/` is the
  typed model of Fuzz in the words of the text's definitions: values,
  signed events, the view of one Fuzz client on one network, and one
  function per derived term; `test_vectors.py` reads the test vectors and grades a Fuzz
  client; `events/` holds NIP-01's signed event (`nip01.py`), the patron
  proof, deletions and the event registry; `drafts.py` drafts the events a
  Nostr public key is asked to sign; `psbt.py` writes a payment from a
  self-checking `Spender` and its `Coin`s; `wire.py` reads and writes a
  transaction's bytes; `bitcoin.py` types what a chain server tells;
  `blossom.py` holds what Blossom defines; and `nip19.py` writes and reads
  NIP-19's npub, note, nprofile, nevent and naddr. The modules whose names
  start with `_` are no public API, apart from the names `__init__.py` and
  `timestamps.py` take from them, which are those modules' own objects. The
  adapters, which the core never imports:
  `adapters/esplora.py` is the chain server, `adapters/relays.py`, on
  nostr-sdk, reads and sends to relays, `adapters/blossom.py` uploads,
  downloads and deletes on Blossom servers, and `adapters/outbound.py` is
  the host guard. `signers.py` and `wallets.py` hold the Signer and Wallet
  adapters, the only modules that touch a secret. `testing/` is the testing
  kit: `testing.sandbox()` starts bitcoind on regtest, an Esplora server
  over it and nak, a relay and a Blossom server, all on 127.0.0.1, for a
  program's own itests.
- `fixtures/`: the writer and key proof vectors, BIP-322's and BIP-340's own
  vectors, NIP-19's own examples, the model's own situations in the test
  vectors' format (`model/situations.json`, signed from the fixed secrets 1
  to 6, so anyone can sign them again), and the recorded bodies and events
  the tests read.
- `tests/`: the unit tests, which run offline with loudpi-fuzz and its dev
  group alone, and build no network client of nostr-sdk or bdkpython
  (`test_offline.py` checks it). The Esplora client's tests read
  `recorded_server.py`, a server process they start on 127.0.0.1 that
  answers with recorded bodies. `itests/` runs the adapters against real
  local processes, nak and bitcoind, apart from the unit tests.
  `tests/test-vectors/` holds the Fuzz text's test vectors, copied from the text's source
  (<https://cassius66.com/posts/fuzz/>) at one commit:
  `test-vectors.md` writes their format and `test-vectors.json` holds them.
  `test_test_vectors.py` fails when either file changes from that commit's.
  `test_levels.py` gives each module one level, from the values at 0 to the
  I/O shell at 6, and reads every import with `ast`, so a module that
  imports from a level above its own fails. Strict mypy reads every file,
  the tests among them.

## License

The Unlicense, in `LICENSE`. Code written by others keeps its own license,
listed in `THIRD_PARTY.md`.
