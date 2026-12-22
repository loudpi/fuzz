"""Publishing through each Signer to a real nak relay, a nak bunker behind
the BunkerSigner, all on 127.0.0.1."""

import threading
import unittest

from loudpi.fuzz import drafts
from loudpi.fuzz.adapters.esplora import Esplora
from loudpi.fuzz.client import Client
from loudpi.fuzz.model.values import FileHash
from loudpi.fuzz.signers import BunkerSigner, NsecSigner
from tests.test_esplora import Served

from .processes import Key, relay

FILE = FileHash("c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf")
SERVED: list[Served] = []


def setUpModule() -> None:
    SERVED.append(Served())
    unittest.addModuleCleanup(SERVED[0].close)


def client(url: str) -> Client:
    return Client(
        chain="signet",
        chain_server=Esplora(SERVED[0].base("signet")),
        read_relays=[url],
        write_relays=[url],
        loopback=True,
    )


class Publish(unittest.TestCase):
    def test_an_nsec_signer_publishes_a_publication(self) -> None:
        signer = NsecSigner(Key().secret)
        with relay() as url:
            outcomes = client(url).publish(drafts.publication(FILE), signer, timeout=10.0).outcomes
            self.assertEqual([o.status for o in outcomes], ["accepted"])
            found = client(url).read(publishers=[signer.key], timeout=10.0)
        self.assertEqual([p.key for p in found.view.publications], [signer.key])

    def test_a_bunker_signer_asks_its_key_once_and_signs_through_the_bunker(self) -> None:
        key = Key()
        expected = NsecSigner(key.secret).key
        with relay() as url, key.bunker(url) as uri:
            signer = BunkerSigner(uri, timeout=15.0, loopback=True)
            self.assertEqual(signer.key, expected)
            self.assertNotIn("secret=", repr(signer))
            before = {thread.ident for thread in threading.enumerate()}
            outcomes = client(url).publish(drafts.publication(FILE), signer, timeout=15.0).outcomes
            after = {thread.ident for thread in threading.enumerate()}
            self.assertEqual([o.status for o in outcomes], ["accepted"])
            found = client(url).read(publishers=[expected], timeout=10.0)
        self.assertEqual([p.key for p in found.view.publications], [expected])
        self.assertEqual(after - before, set())


if __name__ == "__main__":
    unittest.main()
