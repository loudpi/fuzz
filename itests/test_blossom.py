"""client.blossom against a real nak Blossom server on 127.0.0.1."""

import hashlib
import unittest

from loudpi.fuzz.adapters.esplora import Esplora
from loudpi.fuzz.client import Client, NoFileError
from loudpi.fuzz.model.values import FileHash
from loudpi.fuzz.signers import NsecSigner

from .processes import Key, free_port, relay

DATA = b"exam file one"
FILE = FileHash(hashlib.sha256(DATA).hexdigest())


def client(server: str) -> Client:
    return Client(
        chain="signet",
        chain_server=Esplora("https://esplora.example/api"),
        blossom_servers=[server],
        loopback=True,
    )


class Blossom(unittest.TestCase):
    def test_upload_download_and_delete(self) -> None:
        signer = NsecSigner(Key().secret)
        with relay(blossom=True) as url:
            server = url.replace("ws://", "http://")
            blobs = client(server).blossom
            uploaded = blobs.upload(DATA, signer, timeout=10.0)
            self.assertEqual(uploaded.file, FILE)
            self.assertEqual([o.status for o in uploaded.outcomes], ["accepted"])
            self.assertEqual(blobs.download(FILE, timeout=10.0), DATA)
            deleted = blobs.delete(FILE, signer, timeout=10.0)
            self.assertEqual([o.status for o in deleted], ["accepted"])
            with self.assertRaises(NoFileError):
                blobs.download(FILE, timeout=10.0)

    def test_a_server_not_reached_gives_no_file_and_a_failed_upload(self) -> None:
        dead = f"http://127.0.0.1:{free_port()}"
        blobs = client(dead).blossom
        uploaded = blobs.upload(DATA, NsecSigner(Key().secret), timeout=5.0)
        self.assertEqual([o.status for o in uploaded.outcomes], ["failed"])
        with self.assertRaises(NoFileError):
            blobs.download(FILE, timeout=5.0)

    def test_without_loopback_the_guard_refuses_a_local_server(self) -> None:
        with relay(blossom=True) as url:
            server = url.replace("ws://", "http://")
            plain = Client(
                chain="signet",
                chain_server=Esplora("https://esplora.example/api"),
                blossom_servers=[server],
            ).blossom
            uploaded = plain.upload(DATA, NsecSigner(Key().secret), timeout=5.0)
        self.assertEqual([o.status for o in uploaded.outcomes], ["failed"])


if __name__ == "__main__":
    unittest.main()
