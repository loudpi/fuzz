# Structure

- `src/loudpi/fuzz/`: the pure core, and the adapters beside it.
  `src/loudpi/` has no `__init__.py`, so `loudpi` is a namespace package that
  other packages can add modules to. `__init__.py` holds `FUZZ_VERSION` and
  the public names. Among them are the Fuzz kinds and the Fuzz output,
  from `_fuzz.py`: `ADDRESS_KIND`, `PUBLICATION_KIND`, `PATRON_PROOF_KIND`,
  `KINDS`, `DECODER_VECTORS` (the decoder vectors), `patron`, `encode` and
  `payload`. `relay_lists.py`, `fuzz.relay_lists`, reads relay lists:
  `RELAY_LIST`, `INBOX`, `outboxes`, `inboxes`, `write_relays`,
  `read_relays` and `inbox_relays`. `timestamps.py` reads NIP-03 proofs:
  `read`, `check`, `Proof`, `Attestation`, `Stamp` and `ProofError`. `client.py` holds `fuzz.Client`, and `ports.py` the
  shapes each of its slots takes: `ChainSource`, `Relays`, `BlobStore`,
  `Signer` and `Wallet`, and `Store`, the kept mode's slot, which holds
  its events, and `ChainStore`, where `kept.chain` keeps what it read.
  `keep.py` holds the rules each store keeps events by, under its
  `Caps`; `memory.py` holds `MemoryStore`, and `file.py` holds `FileStore`,
  the same rules in one `sqlite3` file that holds its events, and what
  `kept.chain` read, across a restart. `kept.py` holds `fuzz.Kept`, the
  kept mode beside a `fuzz.Client`: it follows on relays what a read of
  the keys and sets a program names asks, keeps it in a `Store`, and
  answers `kept.client`'s reads from it, the values it does not follow
  read live. It also holds the lag report, `Lag` and `RelayLag`.
  `kept_chain.py` holds `kept.chain`, which keeps the tip, the followed
  histories, the proven transactions and which of their blocks are on the
  best chain, and on a `ChainStore` their headers, and passes every other
  chain call to the chain server. It also holds `ChainLag`. `network.py`
  holds each network's first block, the later block of mainnet and signet, and the forms of a relay URL and an
  Esplora URL. The core: `model/` is the
  typed model of Fuzz in the words of the text's definitions: values,
  signed events, the view of one Fuzz client on one network, and one
  function per derived term; `test_vectors.py` reads the test vectors and grades a Fuzz
  client; `events/` holds NIP-01's signed event (`nip01.py`), the patron
  proof and deletions; `drafts.py` drafts the events a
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
- `fixtures/`: the writer vectors, BIP-322's and BIP-340's own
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
  The package ships the Fuzz text's test vectors, `test-vectors.json`, and
  `tests/test-vectors/` holds `test-vectors.md`, their format, both copied from
  the text's source (<https://cassius66.com/posts/fuzz/>) at one commit.
  `test_test_vectors.py` fails when either file changes from that commit's.
  `test_levels.py` gives each module one level, from the values at 0 to the
  I/O shell at 6, and reads every import with `ast`, so a module that
  imports from a level above its own fails. Strict mypy reads every file,
  the tests among them.
