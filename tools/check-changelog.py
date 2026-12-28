#!/usr/bin/env python3
"""Check CHANGELOG.md release-note consistency.

The changelog convention in this tree is strict and machine-checkable:

* the first non-blank line is ``# Changelog``;
* every level-2 heading is exactly ``## X.Y.Z`` (semantic version, no
  leading zeros, no ``Unreleased`` section, no date suffix);
* versions are unique and in strictly descending numeric order
  (newest first -- ``2.10.0`` above ``2.9.0``, not lexicographic);
* every entry has a non-empty body;
* the current version -- ``MAGNUS_VERSION`` from ``src/magnus_quic.h``,
  the same source packaging/prepare-sources.sh and
  packaging/check-assets.sh read -- has an entry, and that entry is
  the topmost one, so a release cannot ship with its notes missing
  or buried under a newer heading.

Headings inside fenced code blocks are ignored, so an entry may quote
an example changelog without tripping the checker.

Usage:
    python3 tools/check-changelog.py [--json]
    python3 tools/check-changelog.py --changelog PATH
        [--version-header PATH | --current-version X.Y.Z]

Defaults resolve relative to the repository root (this script's parent
directory), so the tool works from any working directory.

Exit status: 0 = consistent, 1 = consistency errors found,
2 = usage or I/O error (missing file, unparsable current version).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
# Level-2 heading, but not level-3+.  Group 1 is the whitespace after
# "##" (absent for a glued heading like "##2.61.0", which is malformed
# rather than silently skipped); group 2 is the heading text.
HEADING_RE = re.compile(r"^##(?!#)([ \t]+)?(.*?)[ \t]*$")
FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
DEFINE_RE = re.compile(r'^[ \t]*#define[ \t]+MAGNUS_VERSION[ \t]+"([^"]+)"',
                       re.MULTILINE)


@dataclass
class Entry:
    version: tuple[int, int, int]
    text: str
    line: int          # 1-based line of the heading
    has_body: bool = False


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = VERSION_RE.match(text)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def read_current_version(header: Path) -> str:
    """Return MAGNUS_VERSION from the header; raise ValueError if absent
    or ambiguous."""
    try:
        text = header.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read version header {header}: {exc}") from exc
    found = DEFINE_RE.findall(text)
    if not found:
        raise ValueError(f"no MAGNUS_VERSION define found in {header}")
    if len(set(found)) > 1:
        raise ValueError(
            f"conflicting MAGNUS_VERSION defines in {header}: "
            + ", ".join(sorted(set(found))))
    return found[0]


def check(changelog: Path, current_text: str) -> tuple[list[Entry], list[str]]:
    """Return (entries, errors).  Errors are 'path:line: message'."""
    errors: list[str] = []

    def err(line: int, message: str) -> None:
        errors.append(f"{changelog}:{line}: {message}")

    current = parse_version(current_text)
    if current is None:
        # Caller validates this first; keep check() total anyway.
        return [], [f"current version {current_text!r} is not X.Y.Z"]

    try:
        lines = changelog.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"cannot read changelog {changelog}: {exc}") from exc

    first = next((i for i, line in enumerate(lines, 1) if line.strip()), None)
    if first is None:
        err(1, "changelog is empty")
        return [], errors
    if lines[first - 1].strip() != "# Changelog":
        err(first, "first non-blank line must be '# Changelog', "
                   f"got {lines[first - 1].strip()!r}")

    entries: list[Entry] = []
    fence: str | None = None
    for lineno, line in enumerate(lines, 1):
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)[0]
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            if entries:
                entries[-1].has_body = True
            continue
        if fence is not None:
            if entries and line.strip():
                entries[-1].has_body = True
            continue
        heading = HEADING_RE.match(line)
        if heading:
            text = heading.group(2)
            version = parse_version(text) if heading.group(1) else None
            if version is None:
                err(lineno, f"malformed release heading {line.strip()!r}: "
                            "expected exactly '## X.Y.Z'")
                # Keep scanning the body under the previous entry so a
                # single bad heading does not cascade into bogus
                # empty-entry errors.
                continue
            entries.append(Entry(version=version, text=text, line=lineno))
        elif entries and line.strip():
            entries[-1].has_body = True

    if not entries:
        err(first, "no '## X.Y.Z' release entries found")
        return entries, errors

    seen: dict[tuple[int, int, int], Entry] = {}
    for entry in entries:
        earlier = seen.get(entry.version)
        if earlier is not None:
            err(entry.line, f"duplicate version {entry.text} "
                            f"(first entry at line {earlier.line})")
        else:
            seen[entry.version] = entry
        if not entry.has_body:
            err(entry.line, f"entry {entry.text} has an empty body")

    for previous, entry in zip(entries, entries[1:]):
        if entry.version > previous.version:
            err(entry.line,
                f"version {entry.text} is newer than the entry above it "
                f"({previous.text} at line {previous.line}); entries must "
                "be in strictly descending order, newest first")

    top = entries[0]
    if current not in seen:
        err(top.line, f"no entry for current version {current_text} "
                      f"(topmost entry is {top.text}); the release notes "
                      "for the version in the tree are missing")
    elif top.version != current:
        err(top.line, f"topmost entry is {top.text} but the current "
                      f"version is {current_text} (its entry is at line "
                      f"{seen[current].line}); the current release must "
                      "be the first entry")

    return entries, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check CHANGELOG.md version order, duplicates, and "
                    "that the current version's entry exists on top.")
    parser.add_argument("--changelog", type=Path,
                        default=REPO_ROOT / "CHANGELOG.md",
                        help="changelog to check (default: %(default)s)")
    parser.add_argument("--version-header", type=Path,
                        default=REPO_ROOT / "src" / "magnus_quic.h",
                        help="header defining MAGNUS_VERSION "
                             "(default: %(default)s)")
    parser.add_argument("--current-version", metavar="X.Y.Z",
                        help="current version, overriding --version-header")
    parser.add_argument("--json", action="store_true",
                        help="emit a JSON report instead of text")
    args = parser.parse_args(argv)

    try:
        current_text = args.current_version or read_current_version(
            args.version_header)
        if parse_version(current_text) is None:
            raise ValueError(
                f"current version {current_text!r} is not X.Y.Z")
        entries, errors = check(args.changelog, current_text)
    except ValueError as exc:
        print(f"check-changelog: {exc}", file=sys.stderr)
        return 2

    report = {
        "ok": not errors,
        "changelog": str(args.changelog),
        "current_version": current_text,
        "entries": len(entries),
        "newest": entries[0].text if entries else None,
        "oldest": entries[-1].text if entries else None,
        "errors": errors,
    }
    if args.json:
        print(json.dumps(report, indent=2))
    elif errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"check-changelog: {len(errors)} error(s) in "
              f"{args.changelog} ({len(entries)} entries, current "
              f"version {current_text})", file=sys.stderr)
    else:
        print(f"check-changelog: OK -- {len(entries)} entries, "
              f"{entries[0].text} (current) down to {entries[-1].text}, "
              "strictly descending, no duplicates")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
