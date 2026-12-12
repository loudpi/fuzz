"""The typed model of Fuzz, word for word from the Fuzz text's glossary.

The model reads like the glossary: one name per word, one class per
signed event, one function per derived term, and every derived term a
function of what one Fuzz client has seen.

- values: one type per thing Fuzz names (Key, FileHash, Txid, Sats,
  Coordinate, BitcoinAddress as its script) and one parser each.
- events: the signed events (AddressRecord, Publication, Withdrawal,
  PatronProof, NostrSet) and event(), the parser at the edge.
- bip322: a Bitcoin address's BIP-322 signature.
- chain: Transaction, Output and Block, and transaction(), its parser.
- view: View, what one Fuzz client has seen, and best_chain().
- terms: the derived terms, publication lists and their items among them.
- client: the model sitting the Fuzz test vectors.

Nothing in the model stores a derived result, signs, or reaches a relay or
the chain: a caller reads, builds a View, and asks.
"""
