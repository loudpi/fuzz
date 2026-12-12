"""fuzz.Client against a real nak relay and the recorded Esplora server, all
on 127.0.0.1."""

import threading
import unittest

from loudpi.fuzz import _fuzz as fuzz
from loudpi.fuzz.adapters.esplora import Esplora
from loudpi.fuzz.client import Client
from loudpi.fuzz.model.values import RefusedError
from tests.test_esplora import Served

from .processes import Key, free_port, relay

FILE = "c8738126d14a6154337857f56047935a14355c2b30a423f4b2b3c08805b394cf"
SERVED: list[Served] = []


def setUpModule() -> None:
    SERVED.append(Served())
    unittest.addModuleCleanup(SERVED[0].close)


def client(url: str, read: list[str] | None = None) -> Client:
    return Client(
        chain="signet",
        chain_server=Esplora(SERVED[0].base("signet")),
        read_relays=read if read is not None else [url],
        write_relays=[url],
        loopback=True,
    )


class SendThenRead(unittest.TestCase):
    def test_a_publication_sent_is_read_back_into_the_view(self) -> None:
        key = Key()
        publication = key.sign(fuzz.PUBLICATION_KIND, [["d", FILE]])
        with relay() as url:
            outcomes = client(url).send(publication, timeout=10.0)
            self.assertEqual([(o.server, o.status) for o in outcomes], [(url, "accepted")])
            found = client(url).read(publishers=[str(publication["pubkey"])], timeout=10.0)
        self.assertEqual([p.id for p in found.view.publications], [publication["id"]])
        self.assertEqual(found.missed.relays, ())
        self.assertFalse(found.missed.chain_server)

    def test_a_relay_named_is_sent_to_beside_the_write_relays(self) -> None:
        key = Key()
        note = key.sign(fuzz.PUBLICATION_KIND, [["d", FILE]])
        with relay() as write, relay() as named:
            outcomes = client(write).send(note, named=[named], timeout=10.0)
        self.assertEqual(
            sorted((o.server, o.status) for o in outcomes),
            sorted([(write, "accepted"), (named, "accepted")]),
        )

    def test_a_patron_proof_without_its_d_tag_is_refused_before_any_relay(self) -> None:
        proof = Key().sign(fuzz.PATRON_PROOF_KIND)
        with relay() as url, self.assertRaises(RefusedError):
            client(url).send(proof, timeout=5.0)

    def test_a_read_relay_not_reached_is_missed(self) -> None:
        dead = f"ws://127.0.0.1:{free_port()}"
        with relay() as url:
            found = client(url, read=[dead]).read(publishers=["00" * 32], timeout=5.0)
        self.assertEqual(found.missed.relays, (dead,))


class NothingOutlivesACall(unittest.TestCase):
    def test_no_thread_is_left_after_a_read_or_a_send(self) -> None:
        before = {thread.ident for thread in threading.enumerate()}
        with relay() as url:
            client(url).send(Key().sign(fuzz.PUBLICATION_KIND, [["d", FILE]]), timeout=5.0)
            client(url).read(publishers=["00" * 32], timeout=5.0)
        after = {thread.ident for thread in threading.enumerate()}
        self.assertEqual(after - before, set())


if __name__ == "__main__":
    unittest.main()
