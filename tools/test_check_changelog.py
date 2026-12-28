#!/usr/bin/env python3
"""Tests for tools/check-changelog.py (black-box, via its CLI).

Run from anywhere:
    python3 tools/test_check_changelog.py
    python3 -m unittest discover -s tools -p 'test_*.py'
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
TOOL = TOOLS / "check-changelog.py"
REPO_ROOT = TOOLS.parent


def changelog(*sections: tuple[str, str]) -> str:
    """Build a changelog from (version, body) pairs, in the given order."""
    parts = ["# Changelog\n"]
    for version, body in sections:
        parts.append(f"\n## {version}\n\n{body}\n")
    return "".join(parts)


VALID = changelog(
    ("2.10.0", "### Added\n\n- Newer, and numerically above 2.9.0."),
    ("2.9.0", "### Fixed\n\n- Older."),
    ("2.8.1", "### Fixed\n\n- Oldest."),
)


class CheckChangelogTest(unittest.TestCase):
    def run_tool(self, text: str, *extra: str,
                 current: str = "2.10.0") -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "CHANGELOG.md"
            path.write_text(text, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(TOOL), "--changelog", str(path),
                 "--current-version", current, *extra],
                capture_output=True, text=True)

    def assert_ok(self, result: subprocess.CompletedProcess) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)

    def assert_fails(self, result: subprocess.CompletedProcess,
                     *needles: str) -> None:
        self.assertEqual(result.returncode, 1,
                         result.stdout + result.stderr)
        for needle in needles:
            self.assertIn(needle, result.stderr)

    def test_valid_changelog_passes(self):
        result = self.run_tool(VALID)
        self.assert_ok(result)
        self.assertIn("3 entries", result.stdout)
        self.assertIn("2.10.0 (current) down to 2.8.1", result.stdout)

    def test_numeric_not_lexicographic_order(self):
        # 2.9.0 above 2.10.0 sorts fine as text but is ascending as
        # versions; the checker must reject it.
        text = changelog(
            ("2.9.0", "### Fixed\n\n- x"),
            ("2.10.0", "### Added\n\n- y"),
        )
        self.assert_fails(self.run_tool(text, current="2.9.0"),
                          "strictly descending")

    def test_ascending_order_fails(self):
        text = changelog(
            ("1.0.0", "### Added\n\n- x"),
            ("1.1.0", "### Added\n\n- y"),
        )
        self.assert_fails(self.run_tool(text, current="1.0.0"),
                          "1.1.0", "newer than the entry above")

    def test_duplicate_version_fails(self):
        text = changelog(
            ("2.10.0", "### Added\n\n- x"),
            ("2.9.0", "### Fixed\n\n- y"),
            ("2.9.0", "### Fixed\n\n- again"),
        )
        self.assert_fails(self.run_tool(text), "duplicate version 2.9.0")

    def test_missing_current_version_entry_fails(self):
        self.assert_fails(self.run_tool(VALID, current="2.11.0"),
                          "no entry for current version 2.11.0")

    def test_current_version_not_on_top_fails(self):
        # Entry exists but a newer heading sits above it: the tree's
        # version is not the latest documented release.
        self.assert_fails(self.run_tool(VALID, current="2.9.0"),
                          "topmost entry is 2.10.0",
                          "current version is 2.9.0")

    def test_malformed_headings_fail(self):
        for heading in ("## Unreleased", "## 2.10", "## v2.10.0",
                        "## 02.10.0", "## 2.10.0 - 2026-12-27",
                        "##2.10.0"):
            with self.subTest(heading=heading):
                text = f"# Changelog\n\n{heading}\n\n### Added\n\n- x\n"
                self.assert_fails(self.run_tool(text),
                                  "malformed release heading")

    def test_empty_entry_fails(self):
        text = changelog(
            ("2.10.0", "### Added\n\n- x"),
            ("2.9.0", ""),
        )
        self.assert_fails(self.run_tool(text),
                          "entry 2.9.0 has an empty body")

    def test_missing_title_fails(self):
        text = "## 2.10.0\n\n### Added\n\n- x\n"
        self.assert_fails(self.run_tool(text), "'# Changelog'")

    def test_no_entries_fails(self):
        self.assert_fails(self.run_tool("# Changelog\n"),
                          "no '## X.Y.Z' release entries")

    def test_heading_inside_fenced_block_is_ignored(self):
        text = changelog(
            ("2.10.0",
             "### Added\n\n- Example:\n\n```markdown\n## 9.9.9\n```"),
            ("2.9.0", "### Fixed\n\n- y"),
        )
        self.assert_ok(self.run_tool(text))

    def test_subsections_are_not_release_headings(self):
        # ### lines must not be mistaken for entries (VALID has them);
        # a #### line likewise.
        text = changelog(
            ("2.10.0", "### Added\n\n#### Detail\n\n- x"),
        )
        self.assert_ok(self.run_tool(text))

    def test_json_report(self):
        result = self.run_tool(VALID, "--json")
        self.assert_ok(result)
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["entries"], 3)
        self.assertEqual(report["current_version"], "2.10.0")
        self.assertEqual(report["newest"], "2.10.0")
        self.assertEqual(report["oldest"], "2.8.1")
        self.assertEqual(report["errors"], [])

    def test_json_report_on_failure(self):
        result = self.run_tool(VALID, "--json", current="2.11.0")
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(len(report["errors"]), 1)

    def test_current_version_read_from_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            changelog_path = Path(tmp) / "CHANGELOG.md"
            changelog_path.write_text(VALID, encoding="utf-8")
            header = Path(tmp) / "magnus_quic.h"
            header.write_text('#define MAGNUS_VERSION "2.10.0"\n',
                              encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(TOOL), "--changelog",
                 str(changelog_path), "--version-header", str(header)],
                capture_output=True, text=True)
        self.assert_ok(result)

    def test_header_without_define_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            changelog_path = Path(tmp) / "CHANGELOG.md"
            changelog_path.write_text(VALID, encoding="utf-8")
            header = Path(tmp) / "magnus_quic.h"
            header.write_text("/* no version here */\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(TOOL), "--changelog",
                 str(changelog_path), "--version-header", str(header)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("no MAGNUS_VERSION define", result.stderr)

    def test_missing_changelog_is_usage_error(self):
        result = subprocess.run(
            [sys.executable, str(TOOL), "--changelog",
             str(REPO_ROOT / "no-such-changelog.md"),
             "--current-version", "2.10.0"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)

    def test_real_repository_changelog_passes(self):
        # The actual tree: CHANGELOG.md against MAGNUS_VERSION in
        # src/magnus_quic.h, via the tool's own defaults.
        result = subprocess.run(
            [sys.executable, str(TOOL), "--json"],
            capture_output=True, text=True, cwd="/")
        self.assert_ok(result)
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["newest"], report["current_version"])
        self.assertGreater(report["entries"], 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
