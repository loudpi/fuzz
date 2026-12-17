"""loudpi-fuzz is released under the Unlicense, and THIRD_PARTY.md keeps every notice.

LICENSE is the Unlicense and pyproject.toml names it, so a copy of loudpi-fuzz
carries its license. The notices in THIRD_PARTY.md must be the ones the
source files carry, so a change to either fails here.
"""

import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "loudpi" / "fuzz"


def comment_block(path: Path, first: str) -> str:
    """The run of # comment lines starting at the line that begins with first, uncommented."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"# {first}"))
    block = []
    for line in lines[start:]:
        if not line.startswith("#"):
            break
        block.append(line[2:] if line.startswith("# ") else line[1:])
    return "\n".join(block).strip()


class License(unittest.TestCase):
    def test_license_is_the_unlicense(self) -> None:
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(
            text.startswith(
                "This is free and unencumbered software released into the public domain."
            )
        )
        # GitHub's Unlicense text (gh api licenses/unlicense), unchanged, ends with this line.
        self.assertTrue(text.endswith("please refer to <https://unlicense.org>\n\n"))

    def test_pyproject_names_the_unlicense(self) -> None:
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(project["license"], "Unlicense")
        self.assertEqual(project["license-files"], ["LICENSE", "THIRD_PARTY.md"])

    def test_third_party_keeps_the_bip340_notice(self) -> None:
        notice = comment_block(SRC / "bip340.py", "Copyright (c) Pieter Wuille, Jonas Nick")
        self.assertIn("BSD", (SRC / "bip340.py").read_text())
        self.assertIn(notice, (ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
