"""fuzz.Client: the Bitcoin network it reads, its chain server and its
relays, checked once when it is made; and what it reads and sends through
the chain server, tested on the recorded Esplora server. Its relay reads
and sends run in itests/, against real relays."""

import unittest
from collections.abc import Mapping, Sequence
from typing import cast
from unittest import mock

from loudpi.fuzz import drafts, psbt
from loudpi.fuzz.adapters import esplora
from loudpi.fuzz.client import Client
from loudpi.fuzz.events import nip01
from loudpi.fuzz.events.nip01 import problem
from loudpi.fuzz.model.values import (
    BITCOIN_NETWORKS,
    BitcoinNetwork,
    FileHash,
    Key,
    RefusedError,
)
from loudpi.fuzz.network import GENESIS, OWN_BLOCKS
from loudpi.fuzz.ports import CAP, Filter, Outcome, RelayAnswer, RelayReport
from loudpi.fuzz.signers import NsecSigner

from .test_esplora import TXID, Served, recorded
from .test_view import EVENTS, PUBLICATION, P

ESPLORA = "https://esplora.example/api"
READ = ("wss://read.example",)
WRITE = ("wss://write.example",)
SERVED: list[Served] = []


def setUpModule() -> None:
    SERVED.append(Served())
    unittest.addModuleCleanup(SERVED[0].close)


def made(
    chain: str,
    *,
    live: bool = False,
    loopback: bool = False,
    read_relays: Sequence[str] = READ,
    write_relays: Sequence[str] = WRITE,
    server: str = ESPLORA,
) -> Client:
    return Client(
        chain=chain,
        chain_server=esplora.Esplora(server),
        read_relays=read_relays,
        write_relays=write_relays,
        live=live,
        loopback=loopback,
    )


def with_relays(name: str, relays: tuple[str, ...]) -> Client:
    """A signet Client whose read_relays or write_relays, by name, are relays."""
    if name == "read_relays":
        return made("signet", read_relays=relays)
    return made("signet", write_relays=relays)


STATUS = f"/block/{OWN_BLOCKS['signet'][1]}/status"


class TheClient(unittest.TestCase):
    def test_a_chain_from_a_setting_that_names_no_network_is_refused(self) -> None:
        for chain in ("mainnet", "test", "testnet3", ""):
            with self.subTest(chain=chain), self.assertRaises(RefusedError):
                made(chain)

    def test_a_test_network_holds_what_it_was_given(self) -> None:
        found = made("signet")
        self.assertEqual(
            (found.chain, found.read_relays, found.write_relays), ("signet", READ, WRITE)
        )
        self.assertTrue(found.user_agent.startswith("loudpi-fuzz/"))

    def test_the_clients_user_agent_reaches_an_esplora_that_names_none(self) -> None:
        base = SERVED[0].base("signet")
        named = Client(chain="signet", chain_server=esplora.Esplora(base), user_agent="A program/1")
        assert isinstance(named.chain_server, esplora.Esplora)
        self.assertEqual(named.chain_server.user_agent, "A program/1")
        named.check_genesis(5.0)
        self.assertEqual(SERVED[0].agents(base), ["A program/1", "A program/1"])
        own = esplora.Esplora(base, user_agent="Its own/2")
        kept = Client(chain="signet", chain_server=own, user_agent="A program/1")
        assert isinstance(kept.chain_server, esplora.Esplora)
        self.assertEqual(kept.chain_server.user_agent, "Its own/2")


class Live(unittest.TestCase):
    """Mainnet is read only with live=True, and live=True only on mainnet, as
    Stripe keeps live keys apart from test keys."""

    def test_mainnet_without_live_is_refused(self) -> None:
        with self.assertRaises(RefusedError) as caught:
            made("main")
        self.assertIn("live=True", str(caught.exception))

    def test_mainnet_with_live_is_made(self) -> None:
        self.assertTrue(made("main", live=True).live)

    def test_live_on_a_test_network_is_refused(self) -> None:
        for chain in ("testnet4", "signet", "regtest"):
            with self.subTest(chain=chain), self.assertRaises(RefusedError):
                made(chain, live=True)

    def test_a_live_setting_that_is_not_a_bool_is_refused(self) -> None:
        # A setting read as text is never False: "false", "0" and "no" are true.
        given: tuple[tuple[BitcoinNetwork, object], ...] = (
            ("main", "false"),
            ("main", "0"),
            ("main", "no"),
            ("main", 1),
            ("signet", ""),
        )
        for chain, live in given:
            with self.subTest(chain=chain, live=live):
                with self.assertRaises(RefusedError) as caught:
                    made(chain, live=cast(bool, live))
                self.assertEqual(str(caught.exception), "live is not True or False")


class Loopback(unittest.TestCase):
    """loopback admits relays and hosts on 127.0.0.1 and the like, on any chain
    (the regtest tie goes); the guard refuses them otherwise."""

    def test_loopback_is_made_on_every_network(self) -> None:
        for chain in BITCOIN_NETWORKS:
            with self.subTest(chain=chain):
                self.assertTrue(made(chain, live=chain == "main", loopback=True).loopback)

    def test_a_loopback_setting_that_is_not_a_bool_is_refused(self) -> None:
        for loopback in ("false", "0", 1, ""):
            with self.subTest(loopback=loopback):
                with self.assertRaises(RefusedError) as caught:
                    made("regtest", loopback=cast(bool, loopback))
                self.assertEqual(str(caught.exception), "loopback is not True or False")


class Relays(unittest.TestCase):
    def test_a_relay_list_is_a_list_of_urls_never_one_text(self) -> None:
        # One relay from a setting, given as text, would be read letter by letter.
        for given in ("wss://write.example", (1,)):
            relays = cast(tuple[str, ...], given)
            with self.subTest(given=given):
                with self.assertRaises(RefusedError):
                    made("signet", read_relays=relays)
                with self.assertRaises(RefusedError):
                    made("signet", write_relays=relays)
        self.assertEqual(made("signet", write_relays=list(WRITE)).write_relays, WRITE)

    def test_no_relays_at_all_is_a_client_that_sends_nowhere(self) -> None:
        found = made("signet", read_relays=(), write_relays=())
        self.assertEqual(found.write_relays, ())

    def test_each_relay_is_a_ws_or_wss_url_with_no_credentials(self) -> None:
        for url in (
            "",
            "https://relay.example",
            "wss://",
            "wss://name:secret@relay.example",
            " wss://relay.example",
            "wss://relay.example\n",
        ):
            for name in ("read_relays", "write_relays"):
                with self.subTest(url=url, name=name):
                    with self.assertRaises(RefusedError) as caught:
                        with_relays(name, (WRITE[0], url))
                    self.assertEqual(
                        str(caught.exception),
                        f"{name}[1] is not a ws or wss relay URL with no credentials",
                    )

    def test_a_relay_named_twice_in_one_list_is_refused(self) -> None:
        # Two spellings of one relay are one relay, so send() would give one
        # outcome for the two.
        for twice in (
            ("wss://write.example", "wss://write.example"),
            ("wss://write.example", "WSS://Write.example/"),
        ):
            for name in ("read_relays", "write_relays"):
                with self.subTest(twice=twice, name=name):
                    with self.assertRaises(RefusedError) as caught:
                        with_relays(name, twice)
                    self.assertEqual(str(caught.exception), f"{name}[1] is {name}[0] again")

    def test_a_relay_may_be_read_and_written(self) -> None:
        found = made("signet", read_relays=WRITE, write_relays=WRITE)
        self.assertEqual(found.read_relays, found.write_relays)


class Esplora(unittest.TestCase):
    def test_the_esplora_server_is_an_http_or_https_url(self) -> None:
        for url in (
            "",
            "esplora.example",
            "ftp://esplora.example",
            "wss://esplora.example",
            "https://",
            "https://esplora.example:port",
            None,
        ):
            with self.subTest(url=url):
                with self.assertRaises(RefusedError) as caught:
                    esplora.Esplora(cast(str, url))
                self.assertEqual(
                    str(caught.exception), "the Esplora URL is not an http or https URL"
                )

    def test_an_esplora_url_with_credentials_is_refused_without_them(self) -> None:
        with self.assertRaises(RefusedError) as caught:
            esplora.Esplora("https://name:secret@esplora.example")
        self.assertEqual(
            str(caught.exception), "the Esplora URL holds credentials, which a client does not send"
        )

    def test_an_esplora_url_with_a_path_and_a_port_is_made(self) -> None:
        for url in ("https://mempool.space/signet/api", "http://127.0.0.1:3002"):
            with self.subTest(url=url):
                self.assertEqual(esplora.Esplora(url).url, url)


class Genesis(unittest.TestCase):
    def test_each_network_has_the_hash_of_its_first_block(self) -> None:
        self.assertEqual(tuple(GENESIS), BITCOIN_NETWORKS)
        self.assertEqual(
            GENESIS["main"], "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        )
        self.assertEqual(
            GENESIS["signet"], "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
        )

    def test_no_two_networks_share_a_first_block(self) -> None:
        self.assertEqual(len(set(GENESIS.values())), len(GENESIS))


class ReadsTheChain(unittest.TestCase):
    """A read with no key or set asked reaches no relay: it checks the chain
    server's genesis and reads its tip."""

    def test_a_read_of_nothing_holds_an_empty_view_and_misses_nothing(self) -> None:
        base = SERVED[0].base("signet")
        found = made("signet", server=base).read(timeout=5.0)
        self.assertEqual(found.view.chain, "signet")
        self.assertEqual(found.view.publications, ())
        self.assertEqual(found.missed.chain_server, False)
        self.assertEqual(SERVED[0].asked(base), ["/block-height/0", STATUS, "/blocks/tip/hash"])

    def test_a_chain_server_of_another_chain_is_refused(self) -> None:
        base = SERVED[0].base("signet")
        with self.assertRaises(RefusedError):
            made("regtest", server=base).read(timeout=5.0)
        self.assertEqual(SERVED[0].asked(base), ["/block-height/0"])

    def test_a_chain_server_that_cannot_be_read_is_missed(self) -> None:
        base = SERVED[0].base("broken")
        found = made("signet", server=base).read(timeout=5.0)
        self.assertTrue(found.missed.chain_server)
        self.assertIsNone(found.view.confirmed)


class CappedRelays:
    """Relays that answer every query with one relay that sent EOSE at the
    cap, which a store that keeps the old meaning of missed leaves out."""

    def query(
        self,
        filters: Sequence[Filter],
        relays: Sequence[str],
        *,
        outbox: Sequence[Key],
        timeout: float,
        cap: int = CAP,
        named: Sequence[str] = (),
    ) -> RelayAnswer:
        report = RelayReport(READ[0], eose=True, capped=True)
        return RelayAnswer(events=(), missed=(), reports=(report,))

    def send(
        self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
    ) -> tuple[Outcome, ...]:
        return ()


class Publishes(unittest.TestCase):
    def test_publish_answers_with_the_event_signed_and_each_outcome(self) -> None:
        class Sent(CappedRelays):
            def send(
                self, event: Mapping[str, object], relays: Sequence[str], *, timeout: float
            ) -> tuple[Outcome, ...]:
                return tuple(Outcome(url, "accepted", "") for url in relays)

        client = Client(
            chain="signet",
            chain_server=esplora.Esplora(ESPLORA),
            write_relays=WRITE,
            relays=Sent(),
        )
        signer = NsecSigner("01" * 32)
        found = client.publish(drafts.publication(FileHash("ab" * 32)), signer, created_at=5)
        self.assertEqual((found.event["pubkey"], found.event["created_at"]), (signer.key, 5))
        self.assertIsNone(problem(found.event))
        self.assertEqual(found.outcomes, (Outcome(WRITE[0], "accepted", ""),))


class ReadsTheRelays(unittest.TestCase):
    def test_a_relay_that_hit_the_cap_is_missed(self) -> None:
        base = SERVED[0].base("signet")
        client = Client(
            chain="signet",
            chain_server=esplora.Esplora(base),
            read_relays=READ,
            relays=CappedRelays(),
        )
        found = client.read(publishers=[Key("a" * 64)], timeout=5.0)
        self.assertEqual(found.missed.relays, READ)


class ServedRelays(CappedRelays):
    """Relays that answer every query with the same events, whole."""

    def __init__(self, events: tuple[Mapping[str, object], ...]) -> None:
        self.events = events
        self.queries = 0

    def query(
        self,
        filters: Sequence[Filter],
        relays: Sequence[str],
        *,
        outbox: Sequence[Key],
        timeout: float,
        cap: int = CAP,
        named: Sequence[str] = (),
    ) -> RelayAnswer:
        self.queries += 1
        return RelayAnswer(events=self.events, missed=())


class ReadsEachEventOnce(unittest.TestCase):
    def test_each_event_a_query_gives_is_checked_once(self) -> None:
        # A publication of the test vectors, and a copy that does not hold.
        given = EVENTS[PUBLICATION]
        forged = {**given, "content": "forged"}
        relays = ServedRelays((forged, given))
        client = Client(
            chain="signet",
            chain_server=esplora.Esplora(SERVED[0].base("signet")),
            read_relays=READ,
            relays=relays,
        )
        with mock.patch.object(nip01, "problem", wraps=nip01.problem) as checked:
            found = client.read(publishers=[P], kept=[dict(given)], timeout=5.0)
        self.assertEqual([p.id for p in found.view.publications], [PUBLICATION])
        self.assertEqual(checked.call_count, 2 * relays.queries + 1)


class ReadParses(unittest.TestCase):
    def test_a_bad_key_or_coordinate_is_refused_before_any_request(self) -> None:
        base = SERVED[0].base("signet")
        client = made("signet", server=base)
        nsec = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
        for given in (
            {"publishers": ["not a key"]},
            {"publishers": [nsec]},
            {"patrons": ["ab" * 31]},
            {"sets": ["30000:not-a-key:d"]},
            {"publishers": "ab" * 32},
        ):
            with self.subTest(given=sorted(given)), self.assertRaises(RefusedError) as caught:
                client.read(timeout=2.0, **given)
            self.assertNotIn(nsec, str(caught.exception))
        self.assertEqual(SERVED[0].asked(base), [])


class Broadcast(unittest.TestCase):
    def test_a_signed_transaction_is_sent_once_the_genesis_holds(self) -> None:
        base = SERVED[0].base("signet")
        raw = bytes.fromhex(recorded("tx_hex.txt").strip())
        self.assertEqual(made("signet", server=base).broadcast(raw, timeout=5.0), TXID)
        # The client checks the genesis against its chain, then the adapter
        # reads it again to gate mainnet by live, for a direct caller too.
        self.assertEqual(
            SERVED[0].asked(base),
            ["/block-height/0", STATUS, "/block-height/0", f"/tx {raw.hex()}"],
        )

    def test_the_later_block_is_asked_once_a_client(self) -> None:
        base = SERVED[0].base("signet")
        found = made("signet", server=base)
        found.check_genesis(5.0)
        found.check_genesis(5.0)
        self.assertEqual(SERVED[0].asked(base), ["/block-height/0", STATUS, "/block-height/0"])

    def test_a_custom_signet_is_refused_each_time(self) -> None:
        base = SERVED[0].base("other-signet")
        found = made("signet", server=base)
        for _ in range(2):
            with self.assertRaisesRegex(RefusedError, "block 1 of signet: it serves a custom"):
                found.check_genesis(5.0)
        self.assertEqual(SERVED[0].asked(base), ["/block-height/0", STATUS] * 2)

    def test_nothing_is_sent_to_a_server_of_another_chain(self) -> None:
        base = SERVED[0].base("signet")
        raw = bytes.fromhex(recorded("tx_hex.txt").strip())
        with self.assertRaises(RefusedError):
            made("regtest", server=base).broadcast(raw, timeout=5.0)
        self.assertEqual(SERVED[0].asked(base), ["/block-height/0"])

    def test_bytes_that_are_no_transaction_are_refused_before_any_call(self) -> None:
        base = SERVED[0].base("signet")
        with self.assertRaises(RefusedError):
            made("signet", server=base).broadcast(b"\x02\x00", timeout=5.0)
        with self.assertRaises(RefusedError):
            made("signet", server=base).broadcast(psbt.MAGIC + b"\x00", timeout=5.0)
        self.assertEqual(SERVED[0].asked(base), [])


class Send(unittest.TestCase):
    """send() checks the event before any relay is reached."""

    def test_an_event_that_does_not_hold_is_refused(self) -> None:
        with self.assertRaisesRegex(RefusedError, "does not hold"):
            made("signet").send({"id": "00"}, timeout=1.0)


if __name__ == "__main__":
    unittest.main()
