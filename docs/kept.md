# Kept Mode

`fuzz.Kept` keeps what a read of the keys and sets a program names would
read, and answers that program's reads from what it keeps. It runs beside a
`fuzz.Client`, which stays as it is, on threads of its own, and holds no
Signer and no Wallet. The program names every key it follows. With the
client and the key of the README's example:

```python
kept = fuzz.Kept(
    client,
    publishers=[signer.key],
    store=fuzz.MemoryStore(),  # the default; or fuzz.FileStore(path)
    chain_every=30.0,  # seconds between reads of the chain's tip
)
kept.start(timeout=30.0)  # returns once the read relays are caught up, or at the timeout
reading = kept.client.read(publishers=[signer.key])
lag = kept.lag()
if lag.read_relays_behind > 120.0 or lag.chain.behind > 120.0:
    reading = client.read(publishers=[signer.key])  # read live
kept.follow(patrons=[signer.key])  # and unfollow()
kept.stop()  # or: with fuzz.Kept(...) as kept:
```

On each read relay it follows the filters `Client.read` asks of those keys
and sets. Among them are the Bitcoin addresses the followed histories and
proven transactions pay, at most `Caps.paid` per key, and the keys whose
address records name them, at most `Caps.paid_keys` per address. On each
followed key's write relays (NIP-65, at most 20) it follows that key's own
events. Live REQs hold the filters, each with limit 1, since a REQ counts
as open once its EOSE comes and nostr-rs-relay 0.10.0 sends no EOSE for a
REQ whose filters all have limit 0; each brings at most one stored event
per filter. After a connect, a live REQ sent again with no EOSE in 10
seconds is opened again. After each connect a relay is caught up by
negentropy (NIP-77) where it answers it, else by REQ since the time it was
last caught up less 10 minutes. A relay whose NIP-11 `supported_nips` lists
NIPs and not 77 is not asked for negentropy; one that did not answer it is
asked again a day later at the earliest. The NIP-11 is read at the first
connect, and at a connect a day or more after the last read. So a relay
that answers NIP-77 and does not list it is caught up by REQ, which misses
a new event dated earlier than that. A relay that holds none of what is
followed is caught up once these reads end empty. `kept.chain` reads the
tip and the head of each followed Bitcoin address every `chain_every`
seconds.

Beside the Fuzz kinds, the kept mode follows the kinds and filters the
program names, and no others; the library chooses none. `kinds` are kinds
of each key the program names and of each followed set's key. `filters`
are `fuzz.Filter`s of any keys, each naming its kinds and its authors, and
tag values if it likes, but no ids, `since`, `until` or `limit`. A web
client that shows profiles, file server lists and lists of the keys it
follows, and keeps its own curation sets and mute list:

```python
kept = fuzz.Kept(
    client,
    publishers=[signer.key],
    kinds=[0, 10063, 30003],  # these kinds of each key named
    filters=[fuzz.Filter(kinds=(30003, 10000), authors=(signer.key,))],  # its own sets, mutes
)
kept.start(timeout=30.0)
profiles = fuzz.Filter(kinds=(0,), authors=(signer.key,))
answer = kept.relays.query([profiles], client.read_relays, outbox=[], timeout=10.0)
kept.unfollow(kinds=[10063])  # and follow(kinds=..., filters=...)
```

They follow on the read relays after the Fuzz filters, so a relay's REQ
budget leaves them out first. Each named kind is a filter of its own, so
naming one more leaves what the others follow as it was. A filter with no
tag goes, for each of its authors that is a key named, to that key's write
relays too; a tagged filter does so only when it has one author. Their
events are kept whether Fuzz reads them or not, and `kept.relays.query`
answers a filter from the store when its kinds are followed for the
authors asked with the same tags, or for each author asked with no tags.
A filter of a key given in `outbox` that is not a key named is read live,
as the kept mode does not follow that key's relay list. They are caught
up, capped and reported as the rest: the answer's
`missed` names each relay asked that is not caught up, its `keys` and
`coordinates` what a cap dropped, and `kept.lag()` says the same. The store
applies no kind 5 to them: a filter that names kind 5 keeps its authors'
deletions too, for the program to apply. `kinds` and `filters` suit
replaceable, addressable and other kinds a key writes few of. A kind with
long histories, such as kind 1 or 7, is read whole from each author, and
each event past `Caps.extra` goes to the refused table; past
`Caps.refused` entries the oldest are forgotten, and catch-up reads those
events again after each connect.

An event past the size limits (see [client.md](client.md)) is recorded as
refused, and taken if it arrives again under limits that hold it. A filter answered
from the store then has a report with `relay` `"kept"` whose `too_large` holds
the kind and author of each such event it may match, less those a newer held
version replaces. A tag other than `d` is not kept for a refused event, so it
counts as a match. A `FileStore` file from an earlier version does not mark
what it refused for size until a relay sends that event again.

`kept.client` is a `fuzz.Client` with `kept.relays` and `kept.chain` in its
slots. The values followed are answered from the store, the rest are read
live. A relay not caught up is in `Reading.missed.relays`, and a key or
coordinate whose events a store cap dropped is in `Missed.keys` or
`Missed.coordinates`. `kept.client.send` and `publish` send live, and keep
an event a relay accepted when a filter followed matches it. Every method
is sync; `start` and `stop` refuse a thread with a running asyncio loop,
so call them from such a thread through `asyncio.to_thread`. Once stopped,
every read and send is live.

The store is `fuzz.MemoryStore`, lost at exit, or `fuzz.FileStore(path)`,
one `sqlite3` file held across a restart. `MemoryStore` and `FileStore`
both keep the newest version per coordinate and every kind 5, up to the
counts per key in `fuzz.Caps`. Of
the address records naming a followed Bitcoin address, those of at most
`Caps.keys` keys the program does not name are kept; a further key's
record comes back once that key names a second address. A key whose
records name two addresses or more is kept past `Caps.keys`, so only
`Caps.events` bounds how many such keys are held. Of the kinds and filters
the program names, a kind Fuzz reads is kept by its own rule, and any other
kind, and sets not followed, up to `Caps.extra` events or coordinates per
key and kind, the newest staying. The events a named filter matches, other
than address records, patron proofs, mute lists and relay lists, are
followed events: at most `Caps.followed` in all, those stored longest ago
going first. Past `Caps.events` events in all, those stored longest ago go
first in this order: events of keys the program does not name that decide no
payment, followed events, then the address records, patron proofs, kind 5,
mute lists and relay lists of keys it does not name, and the address records
naming a followed address. A followed event pushes out none of the last two
groups. A kind 5 goes only after the events it names, under either cap, and once
one is dropped a followed event of its key no newer than it is not held, as
it may be the one deleted. The key and kind of a
dropped event are in `Missed.keys`. An event a cap of the whole store dropped
is read again once the program names its key, or names a filter that matches it where none before did. A `FileStore` file of 0.3.0 or 0.4.0 opens,
and is brought to the layout that holds the filters named and the chain.

Open: the keys and kinds a cap dropped are held in memory, so after a restart
on a `FileStore` file a read answers as if whole. Past `Caps.refused` entries
the oldest refused entry is forgotten, a dropped kind 5 among them, and an
event it names is then held again. A followed kind 5 that names a held event of a key not
followed stays until that event goes, so followed events can pass
`Caps.followed`, and each new one is then dropped as it arrives.

A `FileStore` is a `fuzz.ChainStore` too, which keeps a `fuzz.ChainKept`
with a `fuzz.KeptBlock` per block: `kept.chain` keeps there the genesis,
the tip, each followed history at that tip, the transactions patron
proofs name, and each of their blocks with its height, header, time and
whether it is on the best chain. On a file it reads each such block's
header once, at most 32 an update and after the update's other reads are
answered from, and `kept.chain.header` answers it. What is still to be
read again is kept as not known, so a restart reads it again. A kept mode
started again on the file answers `kept.client`'s chain reads from it at
once, Esplora reachable or not, and `start` succeeds with Esplora down.
The file's tip stands, with nothing in `missed`, until a tip read
succeeds or until it is ten minutes old (`kept_chain.STALE`); after that,
while Esplora is down, a read reports it missed. `lag().chain.behind`
counts from the time the file's tip was read. Before its first tip read
the kept mode reads Esplora's genesis and, on mainnet and signet, asks for
the chain's own later block; while Esplora does not hold it, nothing is read
and a read refuses the server. When the genesis is another chain's, the
file's chain is dropped and a read refuses the server, as `start` does
when it finds it. A file kept for another `chain` than the client's is
not answered from, and is written over. It then catches up as it runs: a
head from each history kept, the newest blocks asked again at a new tip,
and the whole read a day after the last one. With a `MemoryStore`,
`kept.chain` keeps nothing across a restart and reads no header.

`kept.followed_on(relay)` gives the names of the items followed on a relay,
the names `store.marks(relay)` uses. An item with no mark there was never
caught up.

`kept.lag()` returns a `fuzz.Lag` without waiting on the network:

- `relays`: a `fuzz.RelayLag` for each relay followed. It says whether the
  relay is connected, a read relay and caught up, and whether its last
  catch-up used NIP-77. `behind` is the seconds since it was last caught
  up, 0.0 while it is and inf when it never was. `unfollowed` counts its
  items over its REQ budget, read live. `unsure` names each item and second
  whose events paging could not read whole. `error` is its last error: a
  connect that failed, the reason of a REQ it closed, no EOSE in time, a
  catch-up read not answered whole, or a NOTICE it sent. The NOTICE a relay
  without NIP-77 answers a negentropy try with is not an error: at most one
  for each try, within 10 seconds of asking, that names negentropy or a
  message the relay does not know, when the try failed. A NOTICE names no
  REQ, so one with such a text about another message sent in those seconds
  is taken for the answer; when that message is a REQ, the REQ then has no
  EOSE, which is an error of its own. A NOTICE does not replace another
  error since the relay was last caught up. `error_at` is the local time
  the error came. Characters that do not print are escaped, and `error` is
  cut to 200 characters. Both stay once the relay is caught up again. While
  it is not caught up, an `error_at` later than `behind` seconds ago came
  since it was last caught up; while it is, `error` came before, or is a
  NOTICE. The kept mode logs each error on the `loudpi.fuzz.adapters.kept`
  logger at WARNING, when it differs from the one logged before, and once
  more after the relay was caught up again; a NOTICE at most once a minute
  for each relay.
- `read_relays_behind`: the largest `behind` of the read relays.
- `outbox_not_caught_up`: how many outbox relays are not caught up.
- `capped`: each key and kind a store cap dropped events of that a filter
  followed may match.
- `full`: True once the store held `Caps.events` events, each of a key the
  program names, at a set it follows or matched by a filter it names and of
  a kind that is not a followed event, and dropped an arriving one, until the program names fewer keys or sets, or
  filters that leave out an event the ones before matched. The events
  dropped are then read again.
- `chain`: a `fuzz.ChainLag`: the kept tip; `behind`, the seconds past the
  time the next tip read was due, and while reads come on time up to a
  second plus the time of an update, since the kept mode checks once a
  second whether one is due; and
  `addresses`, each followed address whose history is not kept, not
  complete or not at the kept tip. A read of a history not kept or not at
  that tip asks the chain server; a read of one kept at that tip in part
  gets it with `complete` False.

A store does not drop an event because a kind 5 names it: the View
applies deletions as the Fuzz text reads them. A relay that applies NIP-09,
as nak does, drops what a kind 5 names. So once the kept mode holds an
event, a kept read and a live read can differ. After a publisher withdraws
a publication by its coordinate, or deletes one by its id, the kept read
still holds it, withdrawn in the first case, so `is_publication` is True
and the key stays a publisher. The live read from a relay that dropped it
does not hold it, so `is_publication` is False, and `is_publisher` is False
for a key with no other publication. An address record a kind 5 names
stays in the kept read too, so `bitcoin_address_of` can differ. A kept mode
started after the deletion never holds the event, and answers as the live
read. A program that reads live when the kept mode lags can see these
answers change.
