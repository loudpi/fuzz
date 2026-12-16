"""The I/O shell, level 6: the adapters that reach a chain server, relays
and the hosts events name. The pure core never imports them.

- esplora: an Esplora chain server.
- kept: the kept loop on relays, on a thread of its own.
- outbound: the host guard, and HTTP within one deadline.
- _reqs: the REQs the kept loop sends one relay, and paging back by until.
- _outbox: NIP-65 and NIP-17 relay lists, the outbox a key writes to.
  Its reads are public at loudpi.fuzz.
"""

from importlib.metadata import version
from typing import Final

# The User-Agent an adapter sends unless the caller names their own
#: the library and its version.
USER_AGENT: Final[str] = f"loudpi-fuzz/{version('loudpi-fuzz')}"
