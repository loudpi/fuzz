"""The guard of outbound.py on hosts that events name, pure parts only.

Resolution and fetches need real hosts, outside these tests; here the checks
run on literal addresses and URLs.
"""

import unittest

from loudpi.fuzz.adapters import outbound
from loudpi.fuzz.model.values import RefusedError

PRIVATE = (
    "127.0.0.1",
    "127.8.9.10",
    "10.0.0.1",
    "172.16.5.4",
    "192.168.1.1",
    "100.64.0.1",
    "169.254.169.254",
    "0.0.0.0",
    "224.0.0.1",
    "255.255.255.255",
    "192.0.2.1",
    "::1",
    "::",
    "fe80::1%eth0",
    "fc00::1",
    "fd12:3456::1",
    "ff02::1",
    "::ffff:10.0.0.1",
    "::ffff:127.0.0.1",
    "2001:db8::1",
    # Outside 2000::/3: IPv4-compatible, IPv4-translated, site-local, unallocated.
    "::a9fe:a9fe",
    "::7f00:1",
    "::808:808",
    "::ffff:0:a00:1",
    "fec0::1",
    "4000::1",
    # NAT64's well-known prefix around a private address, and its local-use prefix.
    "64:ff9b::a9fe:a9fe",
    "64:ff9b::a00:1",
    "64:ff9b::7f00:1",
    "64:ff9b:1::808:808",
    # 6to4's deprecated relay anycast.
    "192.88.99.1",
    # 6to4 and Teredo around private addresses.
    "2002:a9fe:a9fe::",
    "2002:a00:1::",
    "2001:0:a9fe:a9fe::1",
    "2001:0:a00:1::1",
)
PUBLIC = (
    "1.1.1.1",
    "8.8.8.8",
    "93.184.215.14",
    "2606:4700:4700::1111",
    "::ffff:1.1.1.1",
    "64:ff9b::808:808",
)


class Addresses(unittest.TestCase):
    def test_private_and_special_addresses_are_not_global(self) -> None:
        for address in PRIVATE:
            with self.subTest(address=address):
                self.assertFalse(outbound.is_global(address))

    def test_public_addresses_are_global(self) -> None:
        for address in PUBLIC:
            with self.subTest(address=address):
                self.assertTrue(outbound.is_global(address))

    def test_garbage_is_not_global(self) -> None:
        for text in ("", "localhost", "1.2.3", "::g", "1.1.1.1 "):
            with self.subTest(text=text):
                self.assertFalse(outbound.is_global(text))

    def test_every_address_must_be_global(self) -> None:
        self.assertEqual(outbound.checked("relay.example", ["1.1.1.1", "8.8.8.8"]), "1.1.1.1")
        with (
            self.assertLogs("loudpi.fuzz.adapters.outbound", "WARNING") as logs,
            self.assertRaises(RefusedError),
        ):
            outbound.checked("relay.example", ["1.1.1.1", "10.0.0.1"])
        self.assertIn("10.0.0.1, which is not a public address", "\n".join(logs.output))

    def test_a_refusal_never_names_the_resolved_address(self) -> None:
        # The refusal may be shown to anyone a client serves, so it names the host
        # alone and reads the same for a private answer and for no answer.
        reasons = set()
        for addresses in (["10.0.0.1"], ["1.1.1.1", "fd12:3456::1"], ["::1"], []):
            with (
                self.subTest(addresses=addresses),
                self.assertLogs("loudpi.fuzz.adapters.outbound", "WARNING"),
                self.assertRaises(RefusedError) as caught,
            ):
                outbound.checked("db.internal.example", addresses)
            for address in addresses:
                self.assertNotIn(address, str(caught.exception))
            reasons.add(str(caught.exception))
        self.assertEqual(reasons, {f"db.internal.example {outbound.NOT_PUBLIC}"})

    def test_no_address_is_refused(self) -> None:
        with (
            self.assertLogs("loudpi.fuzz.adapters.outbound", "WARNING"),
            self.assertRaises(RefusedError),
        ):
            outbound.checked("relay.example", [])

    def test_loopback_passes_only_when_admitted_and_alone(self) -> None:
        with (
            self.assertLogs("loudpi.fuzz.adapters.outbound", "WARNING"),
            self.assertRaises(RefusedError),
        ):
            outbound.checked("localhost", ["127.0.0.1", "::1"])
        self.assertEqual(outbound.checked("localhost", ["127.0.0.1", "::1"], True), "127.0.0.1")
        for mixed in (["127.0.0.1", "1.1.1.1"], ["127.0.0.1", "10.0.0.1"]):
            with (
                self.subTest(mixed=mixed),
                self.assertLogs("loudpi.fuzz.adapters.outbound", "WARNING"),
                self.assertRaises(RefusedError),
            ):
                outbound.checked("mixed", mixed, True)

    def test_a_scope_id_is_dropped_from_the_address(self) -> None:
        self.assertEqual(outbound.checked("h", ["::1%lo"], loopback=True), "::1")


class BadPorts(unittest.TestCase):
    """The ports the WHATWG Fetch standard blocks, refused for every URL the
    guard takes, loopback included, before a name is looked up or anything
    connects."""

    def test_ssh_and_smtp_are_refused(self) -> None:
        for port in (0, 22, 25):
            for url, schemes in (
                (f"wss://relay.invalid:{port}", outbound.RELAY_SCHEMES),
                (f"ws://127.0.0.1:{port}", outbound.RELAY_SCHEMES),
                (f"https://files.invalid:{port}/x", outbound.HTTP_SCHEMES),
                (f"http://127.0.0.1:{port}/x", outbound.HTTP_SCHEMES),
            ):
                with self.subTest(url=url):
                    with self.assertRaisesRegex(RefusedError, f"port {port}"):
                        outbound.guard(url, schemes, loopback=True)

    def test_a_fetch_of_a_bad_port_is_refused_not_tried(self) -> None:
        with self.assertRaisesRegex(RefusedError, "port 25"):
            outbound.fetch("http://127.0.0.1:25/x", loopback=True, agent="test")

    def test_other_ports_pass(self) -> None:
        for port in (443, 7777, 8443):
            with self.subTest(port=port):
                url = f"wss://relay.example:{port}"
                self.assertEqual(outbound.parse(url, outbound.RELAY_SCHEMES).port, port)


class Urls(unittest.TestCase):
    def test_a_wss_relay_parses(self) -> None:
        target = outbound.parse("wss://relay.example.com/path?x=1", outbound.RELAY_SCHEMES)
        self.assertEqual(
            (target.scheme, target.host, target.port, target.path, target.address),
            ("wss", "relay.example.com", 443, "/path?x=1", ""),
        )

    def test_ports_follow_the_scheme(self) -> None:
        self.assertEqual(outbound.parse("https://h.example", outbound.HTTP_SCHEMES).port, 443)
        self.assertEqual(outbound.parse("wss://h.example:7447", outbound.RELAY_SCHEMES).port, 7447)
        self.assertEqual(outbound.parse("ws://h.example", ("wss",), loopback=True).port, 80)

    def test_plain_schemes_need_loopback_admitted(self) -> None:
        for url, schemes in (
            ("ws://relay.example.com", outbound.RELAY_SCHEMES),
            ("http://site.example.com/x", outbound.HTTP_SCHEMES),
        ):
            with self.subTest(url=url):
                with self.assertRaises(RefusedError):
                    outbound.parse(url, schemes)
                self.assertEqual(outbound.parse(url, schemes, loopback=True).url, url)

    def test_other_schemes_are_refused(self) -> None:
        for url in ("https://relay.example", "file:///etc/passwd", "gopher://x", "relay.example"):
            with self.subTest(url=url), self.assertRaises(RefusedError):
                outbound.parse(url, outbound.RELAY_SCHEMES, loopback=True)

    def test_credentials_are_refused_and_not_echoed(self) -> None:
        for url in ("wss://user:secret@relay.example", "wss://user@relay.example", "wss://@r.x"):
            with self.subTest(url=url):
                with self.assertRaises(RefusedError) as caught:
                    outbound.parse(url, outbound.RELAY_SCHEMES)
                self.assertNotIn("secret", str(caught.exception))

    def test_malformed_urls_are_refused(self) -> None:
        for url in ("wss://", "wss://h:99999", "wss://h:port", "wss://h\n", "wss://hé.example", 7):
            with self.subTest(url=url), self.assertRaises(RefusedError):
                outbound.parse(url, outbound.RELAY_SCHEMES)

    def test_a_plain_scheme_needs_a_loopback_address(self) -> None:
        target = outbound.parse("ws://dev.example:7000", outbound.RELAY_SCHEMES, loopback=True)
        outbound.check_scheme(target, "127.0.0.1")
        with self.assertRaises(RefusedError):
            outbound.check_scheme(target, "1.1.1.1")
        secure = outbound.parse("wss://relay.example", outbound.RELAY_SCHEMES)
        outbound.check_scheme(secure, "1.1.1.1")


if __name__ == "__main__":
    unittest.main()


class Methods(unittest.TestCase):
    def test_only_the_methods_the_library_needs_are_sent(self) -> None:
        # GET and HEAD read; PUT and DELETE are Blossom's upload and delete.
        for method in ("POST", "PATCH", "get"):
            with self.subTest(method=method), self.assertRaises(ValueError):
                outbound.fetch("https://example.com/", method=method, agent="A client")
        self.assertEqual(outbound.METHODS, ("GET", "HEAD", "PUT", "DELETE"))


class Logs(unittest.TestCase):
    def test_the_library_logs_to_a_null_handler_by_default(self) -> None:
        import logging

        import loudpi.fuzz  # noqa: F401

        handlers = logging.getLogger("loudpi.fuzz").handlers
        self.assertTrue(any(isinstance(h, logging.NullHandler) for h in handlers))

    def test_a_failed_fetch_logs_no_query_or_path(self) -> None:
        import socket

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        url = f"http://127.0.0.1:{port}/secret-path?token=s3cret"
        with (
            self.assertLogs("loudpi.fuzz", "WARNING") as logged,
            self.assertRaises(outbound.FetchError),
        ):
            outbound.fetch(url, loopback=True, agent="A client", deadline=2.0)
        text = "\n".join(logged.output)
        self.assertNotIn("s3cret", text)
        self.assertNotIn("secret-path", text)


class Agent(unittest.TestCase):
    """The core names no client: each caller says who is asking.

    That the User-Agent sent is the caller's needs a real server, outside
    these tests.
    """

    def test_a_fetch_without_an_agent_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            outbound.fetch("http://127.0.0.1/", loopback=True)  # type: ignore[call-arg]

    def test_the_core_names_no_agent_of_its_own(self) -> None:
        self.assertFalse(hasattr(outbound, "USER_AGENT"))
