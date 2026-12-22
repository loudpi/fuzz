"""The package: loudpi.fuzz, one module of the loudpi namespace, and the Fuzz it speaks.

The distribution loudpi-fuzz installs loudpi/fuzz/ and nothing at loudpi
itself, so loudpi is a namespace package (PEP 420): another distribution can
put its own module under loudpi beside this one. Its version is its own, and
the summary PyPI shows, the README and a table in it say which Fuzz it
speaks and how many of that Fuzz's test vectors it passes.
"""

import re
import subprocess
import sys
import tomllib
import unittest
from importlib import metadata, resources
from pathlib import Path

import loudpi
from loudpi import fuzz
from loudpi.fuzz import _fuzz as decoder
from loudpi.fuzz import _timestamps, test_vectors

from .test_test_vectors import VECTORS

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")
# The README and the notes it links in docs/, where the public names are written.
DOCS = "\n".join(
    path.read_text(encoding="utf-8")
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
)
# The head of the README's table of the Fuzz each range of the library speaks,
# with the counts of its test vectors, which tests/test_model.py holds to a sitting.
TABLE = "| loudpi-fuzz | Fuzz | Passed | Failed | Not asked |"


def speaks() -> str:
    """The line saying which Fuzz the library speaks."""
    return f"Speaks Fuzz {fuzz.FUZZ_VERSION}"


def table_rows() -> list[list[str]]:
    """The rows of the README's table, each cell stripped of its backquotes."""
    lines = README.splitlines()
    rows = []
    for line in lines[lines.index(TABLE) + 2 :]:
        if not line.startswith("|"):
            break
        rows.append([cell.strip().strip("`") for cell in line.strip("|").split("|")])
    return rows


# A version in the normal form of PEP 440, with no epoch and no local part: the
# release, then any pre-release, post-release and development release.
PEP_440 = re.compile(
    r"(?P<release>[0-9]+(?:\.[0-9]+)*)(?P<pre>(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?P<dev>\.dev[0-9]+)?"
)


def parts(version: str) -> re.Match[str]:
    found = PEP_440.fullmatch(version)
    if found is None:
        raise ValueError(f"not a version in the normal form of PEP 440: {version}")
    return found


def release(version: str) -> str:
    """The release version leads to: 0.1.0 for 0.1.0.dev0 and for 0.1.0."""
    return parts(version)["release"]


def is_prerelease(version: str) -> bool:
    """Whether version is a pre-release or a development release, which pip
    installs only when asked."""
    found = parts(version)
    return found["pre"] is not None or found["dev"] is not None


def numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def admits(versions: str, version: str) -> bool:
    """Whether the range versions, written >=A.B,<C.D as pip reads it, holds version."""
    low, high = versions.split(",")
    if not (low.startswith(">=") and high.startswith("<")):
        raise ValueError(f"not a range of the form >=A.B,<C.D: {versions}")
    return numbers(low[2:]) <= numbers(version) < numbers(high[1:])


# The names a Fuzz client reads Fuzz with that live in private modules, each
# made public at fuzz under the same name.
FROM_FUZZ = (
    "ADDRESS_KIND",
    "PUBLICATION_KIND",
    "PATRON_PROOF_KIND",
    "KINDS",
    "DECODER_VECTORS",
    "encode",
    "patron",
    "payload",
)
# The decoder's other names stay private: each public name is API that only a
# new minor may change. Verdict holds the private Output, so it stays with it.
STAY_PRIVATE = (
    "PAYLOAD_SIZE",
    "SCRIPT_SIZE",
    "Output",
    "Verdict",
    "verdict",
)
# The names of the public module fuzz.timestamps, from _timestamps.
FROM_TIMESTAMPS = ("Attestation", "Proof", "ProofError", "Stamp", "check", "read")


class Public(unittest.TestCase):
    """Names that were private load from a public place and are the same objects."""

    def test_fuzz_names_the_decoder_s_own_objects(self) -> None:
        for name in FROM_FUZZ:
            with self.subTest(name=name):
                self.assertIs(getattr(fuzz, name), getattr(decoder, name))
                self.assertIn(name, fuzz.__all__)

    def test_the_relay_list_names_live_in_fuzz_relay_lists_alone(self) -> None:
        names = ("RELAY_LIST", "INBOX", "outboxes", "inboxes")
        for name in (*names, "write_relays", "read_relays", "inbox_relays"):
            with self.subTest(name=name):
                self.assertTrue(hasattr(fuzz.relay_lists, name))
                self.assertFalse(hasattr(fuzz, name))

    def test_the_library_keeps_no_registry_of_kinds(self) -> None:
        from loudpi.fuzz import events

        for name in ("register", "registered", "REGISTRY", "Kind", "Validator"):
            with self.subTest(name=name):
                self.assertFalse(hasattr(events, name))

    def test_kept_shows_its_clients_and_keeps_its_insides_private(self) -> None:
        client = fuzz.Client(chain="regtest", chain_server=fuzz.Esplora("http://127.0.0.1:1"))
        kept = fuzz.Kept(client)
        public = sorted(name for name in vars(kept) if not name.startswith("_"))
        self.assertEqual(public, ["chain", "client", "relays"])

    def test_timestamps_names_the_private_module_s_own_objects(self) -> None:
        from loudpi.fuzz import timestamps

        self.assertIs(fuzz.timestamps, timestamps)
        self.assertIn("timestamps", fuzz.__all__)
        self.assertEqual(sorted(timestamps.__all__), sorted(FROM_TIMESTAMPS))
        for name in FROM_TIMESTAMPS:
            with self.subTest(name=name):
                self.assertIs(getattr(timestamps, name), getattr(_timestamps, name))

    def test_the_decoder_s_other_names_stay_private(self) -> None:
        for name in STAY_PRIVATE:
            with self.subTest(name=name):
                self.assertTrue(hasattr(decoder, name))
                self.assertNotIn(name, fuzz.__all__)
                self.assertFalse(hasattr(fuzz, name))
                self.assertNotIn(f"`{name}`", DOCS)

    def test_the_decoder_s_version_is_fuzz_version(self) -> None:
        # The decoder's VERSION stays private: FUZZ_VERSION names the same Fuzz,
        # and a second public name for it could be read as the library's version.
        self.assertNotIn("VERSION", fuzz.__all__)

    def test_the_docs_list_each_public_name(self) -> None:
        for name in (*FROM_FUZZ, *FROM_TIMESTAMPS, "timestamps.py"):
            with self.subTest(name=name):
                self.assertIn(f"`{name}`", DOCS)


class Namespace(unittest.TestCase):
    def test_loudpi_has_no_init(self) -> None:
        self.assertTrue((ROOT / "src" / "loudpi" / "fuzz" / "__init__.py").is_file())
        self.assertFalse((ROOT / "src" / "loudpi" / "__init__.py").exists())

    def test_loudpi_is_imported_as_a_namespace(self) -> None:
        spec = loudpi.__spec__
        self.assertIsNotNone(spec)
        assert spec is not None
        self.assertIsNone(spec.origin)
        self.assertIsNotNone(spec.submodule_search_locations)

    def test_fuzz_is_the_module_loudpi_fuzz(self) -> None:
        self.assertEqual(fuzz.__name__, "loudpi.fuzz")
        self.assertIs(loudpi.fuzz, fuzz)

    def test_the_distribution_ships_loudpi_fuzz(self) -> None:
        self.assertEqual(PYPROJECT["project"]["name"], "loudpi-fuzz")
        backend = PYPROJECT["tool"]["uv"]["build-backend"]
        self.assertEqual(backend["module-name"], "loudpi.fuzz")

    def test_importing_the_package_opens_no_connection(self) -> None:
        # The package's names load the library and its wheels; an audit hook
        # refuses any socket, connect or name lookup while it loads.
        code = (
            "import sys\n"
            "def offline(event, args):\n"
            "    if event in ('socket.__new__', 'socket.connect', 'socket.getaddrinfo'):\n"
            "        raise RuntimeError(event)\n"
            "sys.addaudithook(offline)\n"
            "from loudpi import fuzz\n"
            "print(fuzz.Client.__name__, fuzz.WifWallet.__name__, fuzz.drafts.__name__)\n"
            "print('nostr_sdk' in sys.modules, 'bdkpython' in sys.modules)"
        )
        run = subprocess.run(
            [sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True
        )
        self.assertEqual(
            run.stdout.split(), ["Client", "WifWallet", "loudpi.fuzz.drafts", "True", "True"]
        )

    def test_a_name_that_needs_no_wheel_loads_none(self) -> None:
        # The two wheels are most of the time an import takes.
        code = (
            "import sys\n"
            "from loudpi import fuzz\n"
            f"fuzz.key({'ab' * 32!r}), fuzz.encode, fuzz.drafts, fuzz.timestamps, fuzz.Filter\n"
            "fuzz.MemoryStore, fuzz.FileStore, fuzz.Esplora, fuzz.outboxes\n"
            "print([name for name in ('nostr_sdk', 'bdkpython') if name in sys.modules])"
        )
        run = subprocess.run(
            [sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True
        )
        self.assertEqual(run.stdout.strip(), "[]")

    def test_the_package_says_it_is_typed(self) -> None:
        # PEP 561: a type checker reads the package's own annotations.
        self.assertTrue(resources.files(fuzz).joinpath("py.typed").is_file())

    def test_the_library_installs_no_command(self) -> None:
        # The command line is dropped: a
        # library, not a tool.
        self.assertNotIn("scripts", PYPROJECT["project"])


class Setup(unittest.TestCase):
    def test_the_one_extra_only_checks_signatures_faster(self) -> None:
        # A plain install needs what it always did and gives the same answers.
        extras = PYPROJECT["project"]["optional-dependencies"]
        self.assertEqual(extras, {"fast": ["btclib-libsecp256k1==0.7.1.3"]})

    def test_it_stands_on_nostr_sdk_and_bdkpython_with_no_extra(self) -> None:
        # One install: both wheels are plain
        # dependencies, from the versions tested to the next
        # that may break them: nostr-sdk is before 1.0, so a
        # minor may break it.
        wanted = ["bdkpython>=3.2.0,<4", "nostr-sdk>=0.45.2,<0.46"]
        self.assertEqual(sorted(PYPROJECT["project"]["dependencies"]), wanted)
        found = metadata.requires("loudpi-fuzz") or []
        for requirement in wanted:
            self.assertIn(requirement, [line.replace(" ", "") for line in found])

    def test_uv_and_mypy_use_the_oldest_python_it_supports(self) -> None:
        # Code that passes on the oldest Python requires-python admits may use
        # nothing newer, so uv (through .python-version), mypy and ruff all
        # take that Python, whatever newer one the machine holds.
        pinned = (ROOT / ".python-version").read_text(encoding="utf-8").strip()
        self.assertEqual(PYPROJECT["project"]["requires-python"], f">={pinned}")
        self.assertEqual(PYPROJECT["tool"]["mypy"]["python_version"], pinned)
        target = "py" + pinned.replace(".", "")
        self.assertEqual(PYPROJECT["tool"]["ruff"]["target-version"], target)


class Version(unittest.TestCase):
    """The library numbers its own API; the Fuzz it speaks is data beside it."""

    def test_the_installed_version_is_the_one_in_pyproject(self) -> None:
        # A stale install would answer these tests for another version.
        self.assertEqual(metadata.version("loudpi-fuzz"), PYPROJECT["project"]["version"])

    def test_a_final_version_waits_for_the_exam_of_its_fuzz(self) -> None:
        # A final version promises the Fuzz FUZZ_VERSION names, so it waits until
        # the pinned test vectors are that Fuzz's. Until then the version is a development
        # release of the one it leads to.
        version = metadata.version("loudpi-fuzz")
        pinned = test_vectors.load(VECTORS).version
        self.assertTrue(
            is_prerelease(version) or pinned == f"Fuzz {fuzz.FUZZ_VERSION}",
            f"{version} is a final version, but the pinned test vectors are {pinned!r}",
        )

    def test_the_decoder_follows_the_fuzz_the_package_speaks(self) -> None:
        # _fuzz.py writes the version of the text its decoder follows, and
        # tests/test_fuzz.py checks it is 3.0.0. Until _fuzz.py leaves the
        # package, the two must name the same Fuzz.
        self.assertEqual(decoder.VERSION, fuzz.FUZZ_VERSION)

    def test_the_summary_says_which_fuzz_it_speaks(self) -> None:
        self.assertEqual(PYPROJECT["project"]["description"], speaks())

    def test_the_metadata_links_the_fuzz_it_speaks(self) -> None:
        # PyPI lists a link labelled with the Fuzz the library speaks, and no
        # link labelled with another Fuzz.
        urls = metadata.metadata("loudpi-fuzz").get_all("Project-URL") or []
        labels = [url.split(",")[0] for url in urls if url.startswith("Fuzz ")]
        self.assertEqual(labels, [f"Fuzz {fuzz.FUZZ_VERSION}"])

    def test_the_readme_says_it_under_its_name(self) -> None:
        # The repo standard opens a README with a GIF of the name, then the
        # `# name` heading and the thesis, so the line is the one under the
        # first heading, whatever stands above it and whatever the name.
        lines = [line for line in README.splitlines() if line]
        heading = next(i for i, line in enumerate(lines) if line.startswith("# "))
        self.assertEqual(lines[heading + 1], speaks())

    def test_the_readme_table_maps_this_version_to_its_fuzz(self) -> None:
        # A development release speaks the Fuzz of the release it leads to.
        version = release(PYPROJECT["project"]["version"])
        spoken = [row[1] for row in table_rows() if admits(row[0], version)]
        self.assertEqual(spoken, [fuzz.FUZZ_VERSION])


if __name__ == "__main__":
    unittest.main()
