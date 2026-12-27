# loudpi-fuzz

Speaks Fuzz 3.0.0

A Python library that reads and writes [Fuzz](https://cassius66.com/posts/fuzz/), patronage recorded on Bitcoin and Nostr.

## Use

```bash
uv add loudpi-fuzz
```

Python 3.14. Import it as `from loudpi import fuzz`. Before 1.0.0 a new minor version may break the API; `fuzz.FUZZ_VERSION` names the Fuzz it speaks. Each range below speaks one Fuzz and counts its 126 test vectors:

| loudpi-fuzz | Fuzz | Passed | Failed | Not asked |
|---|---|---|---|---|
| `>=0.1,<0.2` | 3.0.0 | 126 | 0 | 0 |
| `>=0.2,<0.3` | 3.0.0 | 126 | 0 | 0 |
| `>=0.3,<0.4` | 3.0.0 | 126 | 0 | 0 |
| `>=0.4,<0.5` | 3.0.0 | 126 | 0 | 0 |
| `>=0.5,<0.6` | 3.0.0 | 126 | 0 | 0 |
| `>=0.6,<0.7` | 3.0.0 | 126 | 0 | 0 |
| `>=0.7,<0.8` | 3.0.0 | 126 | 0 | 0 |
| `>=0.8,<0.9` | 3.0.0 | 126 | 0 | 0 |

A throwaway key on signet: a file uploaded to Blossom, its publication sent, and the publisher read back.

```python
import secrets

from loudpi import fuzz
from loudpi.fuzz.model import terms

signer = fuzz.NsecSigner(secrets.token_hex(32))
client = fuzz.Client(
    chain="signet",
    chain_server=fuzz.Esplora("https://mempool.space/signet/api"),
    read_relays=["wss://relay.example"],
    write_relays=["wss://relay.example"],
    blossom_servers=["https://blossom.example"],
)
uploaded = client.blossom.upload(b"a file", signer)
client.publish(fuzz.drafts.publication(uploaded.file), signer)
reading = client.read(publishers=[signer.key])
patrons = terms.patrons_of(reading.view, signer.key)
```

`chain="signet"` is the default signet: a custom signet, such as Mutinynet, is refused.

The client, the kept mode and the layout of the code: [docs/](docs/).

To run the tests from a clone:

```bash
uv sync
uv run python -m unittest discover -s tests -t .
uv run ruff check && uv run ruff format --check && uv run mypy
```

## License

The Unlicense. Code by others keeps its own license, listed in `THIRD_PARTY.md`.
