# The Client

`fuzz.Client` reads a chain server only once its first block is that of the
Bitcoin network named, and on mainnet and signet its best chain also holds
that network's own later block, block 478559 or block 1 (asked once a
client), since Bitcoin Cash shares mainnet's first block and every custom
signet shares signet's. A server not yet synced to that block is refused too.
It reads mainnet only with `live=True`; a broadcast to
mainnet is refused without it, by the client and by `fuzz.Esplora` itself.
It trusts its one chain server for transactions, spent outputs, the tip and
the best chain, and checks only those blocks. It sends to its write relays
and the relays a call names, never to a relay an event names. A read
through `Relays.query` takes at most a cap of events per filter and relay.
One `REQ` asks at most 1,000 events; a larger cap is read back by `until`,
and one second that holds more than 1,000 is capped and missed.
A `Filter` refuses an id that is not 64 lowercase hex characters, a `since`
or `until` below zero, and a `limit` below one.
It answers a `RelayAnswer`: its events, the write relays asked for each
outbox key, and one `RelayReport` per relay tried. A report says whether the
relay sent EOSE, whether it hit the cap, its error, and the ids of the events
it sent, and in `too_large` the kind and author of each event left out for
its size or tags, both as the event claims them. A relay that sent CLOSED,
with any reason, or no EOSE in time, or that hit the cap, is missed, in the answer and in `Reading.missed`. A store
that keeps events can fill the same report. Each call is
sync and keeps nothing once it returns. The library logs to a
`logging.NullHandler` until the program adds a handler of its own.

A relay is read within limits. `NostrRelays(relay_bytes=, query_bytes=)` takes
byte limits lower than the two below; parsed events may take up to 12 times
their bytes in memory. One call takes at most 2 MiB from a relay and
8 MiB from all of its relays together, each relay keeping a 256 KiB share. A
relay past that is cut and missed, its report says why, and the others count.
An event over 128 KiB or 2000 tags is left out alone, or over 512 KiB or
10,000 tags for kind 3 and kinds 10000 to 30003 asked by a filter that names
their author, and its relay's report
names it in `too_large`; the relay is not missed for it. An event's tags past 32, a
tag of more than four strings counting as one for each four,
count against 10,000 a relay and 40,000 a query; an event past that is left
out and its relay is missed. One `Client.read` holds at most 16 MiB of content
and tag text and 40,000 such tags; past either, the read relays are missed.
The kept mode checks and stores events as they arrive, records an event over
the size limits as refused, and allows 8 MiB a relay and 16 MiB in all in each
minute. A store's caps count events, not bytes.

An address record's BIP-322 signature is checked in full, and only for an
address that was asked for: a record an address query gives whose `bitcoin`
tag names another is skipped. A signature that does not hold is remembered,
up to 4096 of them, and costs nothing again. One read starts at most 4000
signature checks, the records of the keys asked first; a record past that is
not checked and its Bitcoin address is in `Reading.missed`. A relay whose
answer to a by-address query is full is asked for up to 4 older pages; past
them, those addresses are in `Reading.missed`. The `fast` extra,
`loudpi-fuzz[fast]`, checks with libsecp256k1 through
`btclib-libsecp256k1`; without it the library's Python code gives the same
answers, about 70 times slower for each check. The extra has wheels for
Linux, macOS and Windows; where it has none, installing it builds from source
and needs a C compiler and CMake.

A `ChainSource` reads a Bitcoin address's `History` whole, or its `Head`,
the newest part: `fuzz.Esplora` reads chain pages, newest first, until a
full page holds a confirmed transaction of a kept `History`. Each
`ChainTx` carries its block, and that block's height and time as the
server gives them, so a program shows a payment's time without reading
the header. `header` reads a block's 80 byte header; `fuzz.Esplora`
refuses one that does not hash to the block.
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
reads a `test-vectors.json`, and `grade()` asks the client each question a test
vector holds and returns each answer that differs. The package ships the Fuzz
text's file beside the module. A client may lack a method only for the
questions Definitions And Test Vectors, Conformance And Test Vectors lets it
skip, which `skips()` names:

```python
from pathlib import Path
from loudpi.fuzz import test_vectors
from loudpi.fuzz.model.client import ModelClient

vectors = Path(test_vectors.__file__).with_name("test-vectors.json")
for vector in test_vectors.load(vectors).vectors:
    print(
        vector.id,
        test_vectors.grade(vector, ModelClient),
        test_vectors.skips(vector, ModelClient(vector.situation)),
    )
```

`ModelClient`, the model sitting the test vectors, answers every reading question,
checks the bytes offered for a file's hash, and drafts the events a key is
asked to sign and the payments it is asked to make through
`loudpi.fuzz.drafts`. It passes all 126 of the text's test vectors, as the
README's table says.
