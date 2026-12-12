"""The unit tests build no network adapter of nostr-sdk or bdkpython.

The offline hook sees Python's sockets only; nostr-sdk and bdkpython open
theirs in Rust, where no audit hook reaches. So no unit test may import the
library's relay adapter or build a client of either wheel that reaches a
server: those run in itests/, against local processes. This test reads every
unit test with ast and fails on such an import or name.
"""

import ast
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
# The modules and names that build a client which reaches a server.
NETWORK_MODULES = {"loudpi.fuzz.adapters.relays", "loudpi.fuzz.adapters._loop"}
NETWORK_NAMES = {
    "nostr_sdk": {"Client", "ClientBuilder", "NostrConnect", "Relay", "LocalRelayBuilder"},
    "bdkpython": {"EsploraClient", "ElectrumClient"},
}


def reaches(path: Path) -> list[str]:
    """Each import in path of a module or name that builds a network client."""
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), str(path))):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name in NETWORK_MODULES]
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            if node.module in NETWORK_MODULES:
                found.append(node.module)
            names = NETWORK_NAMES.get(node.module, set())
            found += [f"{node.module}.{a.name}" for a in node.names if a.name in names]
            if node.module == "loudpi.fuzz.adapters":
                found += [f"adapters.{a.name}" for a in node.names if a.name in ("relays", "_loop")]
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.attr in NETWORK_NAMES.get(node.value.id, set()):
                found.append(f"{node.value.id}.{node.attr}")
    return found


class NoRustNetworkInUnitTests(unittest.TestCase):
    def test_no_unit_test_builds_a_network_client_of_the_wheels(self) -> None:
        for path in sorted(TESTS.glob("*.py")):
            with self.subTest(file=path.name):
                self.assertEqual(reaches(path), [])

    def test_the_check_sees_such_an_import(self) -> None:
        sample = TESTS.parent / "itests" / "test_relays.py"
        self.assertIn("loudpi.fuzz.adapters.relays", reaches(sample))


if __name__ == "__main__":
    unittest.main()
