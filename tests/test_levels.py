"""The levels: a module imports only from its own level and below.

A module's level is the highest of the words it holds:
values at 0; what was seen, the events, the chain and the View, at 1;
publishing at 2; patronage at 3; conventions at 4; the test vectors and the version
at 5; and at 6 the I/O shell, which reaches relays, chain servers and hosts.
LEVELS maps each module of today's tree to its level, and the test reads
every import of every module with ast, so a module that reaches above its
level, or a module the map does not name, fails.
"""

import ast
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Final

SOURCE = Path(__file__).resolve().parent.parent / "src"
PACKAGE = "loudpi.fuzz"

LEVELS: Final[dict[int, tuple[str, ...]]] = {
    # Values: one type per thing, its parser, and the encodings and curve
    # arithmetic under them. network is the value a program makes from its
    # settings, and nip19 the text a key or an event is shown as.
    0: (
        "bip340",
        "events.nip01",
        "events.tags",
        "model.bip322",
        "model.curve",
        "model.ecdsa",
        "model.script",
        "model.values",
        "network",
        "nip19",
        "_timestamps",
        "timestamps",
        "wire",
    ),
    # What was seen: signed events, transactions and the View, the Fuzz
    # output, the chain reads' shapes, a payment, and the events the kept
    # mode holds in memory or in a file and its rules.
    1: (
        "bitcoin",
        "events",
        "events.deletion",
        "events.proofs",
        "file",
        "_fuzz",
        "keep",
        "memory",
        "model.chain",
        "model.events",
        "model.view",
        "ports",
        "psbt",
        "relay_lists",
    ),
    # Patronage: the patron proof.
    3: ("events.patron_proof",),
    # Every derived term, to the conventions: the publication list.
    4: (
        "drafts",
        "model.terms",
    ),
    # The test vectors, the client that sits them, and the version.
    5: (
        "test_vectors",
        "model",
        "model.client",
    ),
    # The I/O shell, and the package's public face, which names it.
    6: (
        "",
        "adapters",
        "adapters._held",
        "adapters.blossom",
        "adapters._loop",
        "adapters.esplora",
        "adapters.kept",
        "adapters.outbound",
        "adapters._pinned",
        "adapters._reqs",
        "adapters.relays",
        "blossom",
        "client",
        "kept",
        "kept_chain",
        "signers",
        "testing",
        "testing._esplora",
        "testing._reference",
        "testing._rpc",
        "testing._sandbox",
        "wallets",
    ),
}


def name_of(path: Path) -> str:
    """The module a file under src/loudpi/fuzz is, below the package: '' for
    the package itself, model for model/__init__.py."""
    parts = path.relative_to(SOURCE / "loudpi" / "fuzz").with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def modules() -> dict[str, Path]:
    """Every module of the library by its name below the package."""
    return {name_of(path): path for path in sorted((SOURCE / "loudpi" / "fuzz").rglob("*.py"))}


def level_of() -> dict[str, int]:
    return {name: level for level, names in LEVELS.items() for name in names}


def imported(name: str, path: Path, known: set[str]) -> set[str]:
    """The library's modules a module imports, by name below the package: a
    name imported from a module counts as that module, and a submodule
    imported from a package as the submodule."""
    package = [part for part in name.split(".") if part]
    if path.name != "__init__.py":
        package = package[:-1]
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(), str(path))):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
            stems = [name.removeprefix(PACKAGE).removeprefix(".") for name in names]
            found |= {stem for stem in stems if stem in known}
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package[: len(package) - (node.level - 1)]
                stem = ".".join(parts + ([node.module] if node.module else []))
            elif node.module == PACKAGE or (node.module or "").startswith(PACKAGE + "."):
                stem = (node.module or "").removeprefix(PACKAGE).removeprefix(".")
            elif node.module == "loudpi" and "fuzz" in [alias.name for alias in node.names]:
                found.add("")
                continue
            else:
                continue
            for alias in node.names:
                inner = f"{stem}.{alias.name}" if stem else alias.name
                found.add(inner if inner in known else stem)
    found.discard(name)
    return found


class Imported(unittest.TestCase):
    def test_every_way_to_import_the_library_is_read(self) -> None:
        ways = {
            "from loudpi import fuzz": "",
            "import loudpi.fuzz": "",
            "import loudpi.fuzz.client": "client",
            "from loudpi.fuzz import client": "client",
            "from loudpi.fuzz.client import Client": "client",
            "from . import client": "client",
            "from .client import Client": "client",
        }
        with TemporaryDirectory() as folder:
            path = Path(folder) / "wire.py"
            for line, target in ways.items():
                with self.subTest(line=line):
                    path.write_text(line + "\n")
                    self.assertEqual(imported("wire", path, {"", "client", "wire"}), {target})


class Levels(unittest.TestCase):
    def test_each_module_has_one_level(self) -> None:
        named = [name for names in LEVELS.values() for name in names]
        self.assertEqual(len(named), len(set(named)), "a module named twice")
        self.assertEqual(sorted(named), sorted(modules()))

    def test_no_module_imports_from_a_level_above_its_own(self) -> None:
        levels = level_of()
        found = modules()
        for name, path in found.items():
            for target in sorted(imported(name, path, set(found))):
                with self.subTest(module=name, imports=target):
                    self.assertLessEqual(levels[target], levels[name])


if __name__ == "__main__":
    unittest.main()
