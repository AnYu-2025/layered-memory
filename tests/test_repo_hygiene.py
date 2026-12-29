# SPDX-License-Identifier: MIT
"""Repository line-ending hygiene: .gitattributes LF rules and tracked sources."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GITATTRIBUTES = ROOT / ".gitattributes"
HASH_PINNED_CRLF = frozenset(
    {
        Path("src/layered_memory/service.py"),
        Path("upstream/layered_memory.py"),
    }
)
LF_SUFFIXES = (".py", ".java", ".md", ".sh", ".yml")
REQUIRED_LF_PATTERNS = (
    "*.py text eol=lf",
    "*.java text eol=lf",
    "*.kt text eol=lf",
    "*.gradle text eol=lf",
    "*.xml text eol=lf",
    "*.html text eol=lf",
    "*.css text eol=lf",
    "*.js text eol=lf",
    "*.json text eol=lf",
    "*.md text eol=lf",
    "*.yml text eol=lf",
    "*.yaml text eol=lf",
    "*.toml text eol=lf",
    "*.sh text eol=lf",
    "*.txt text eol=lf",
)
REQUIRED_CRLF_PATTERNS = (
    "*.bat text eol=crlf",
    "*.ps1 text eol=crlf",
)
REQUIRED_BINARY_PATTERNS = (
    "*.png binary",
    "*.jpg binary",
    "*.apk binary",
    "*.jar binary",
    "*.so binary",
)


def _tracked_files() -> list[Path]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    names = [item for item in proc.stdout.decode("utf-8").split("\0") if item]
    return [Path(name) for name in names]


class RepoHygieneTests(unittest.TestCase):
    def test_gitattributes_enforces_lf_for_sources(self) -> None:
        self.assertTrue(GITATTRIBUTES.is_file(), ".gitattributes must exist at repo root")
        text = GITATTRIBUTES.read_text(encoding="utf-8")
        for pattern in REQUIRED_LF_PATTERNS:
            self.assertIn(pattern, text)
        for pattern in REQUIRED_CRLF_PATTERNS:
            self.assertIn(pattern, text)
        for pattern in REQUIRED_BINARY_PATTERNS:
            self.assertIn(pattern, text)
        self.assertIn("src/layered_memory/service.py -text", text)
        self.assertIn("upstream/layered_memory.py -text", text)

    def test_tracked_sources_use_lf_line_endings(self) -> None:
        offenders: list[str] = []
        scanned = 0
        for rel in _tracked_files():
            if rel.suffix.lower() not in LF_SUFFIXES:
                continue
            if rel in HASH_PINNED_CRLF:
                data = (ROOT / rel).read_bytes()
                self.assertIn(b"\r\n", data, f"{rel} is hash-pinned and must keep CRLF")
                continue
            path = ROOT / rel
            if not path.is_file():
                continue
            scanned += 1
            if b"\r\n" in path.read_bytes():
                offenders.append(str(rel))
        self.assertGreater(scanned, 20)
        self.assertEqual(offenders, [], f"CRLF found in tracked sources: {offenders}")
