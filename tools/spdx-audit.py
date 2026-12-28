# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 IORESPONSE
"""Audit SPDX-License-Identifier headers in the Magnus source tree.

Magnus ships under the custom terms in LICENSE (use permitted, no
modification), which has no standard SPDX identifier.  The packaging
spec (packaging/magnus.spec) already names that license
``Apache-2.0``, so that is the default expected
expression here.  If the project license ever changes (for example to
Apache-2.0 for an open core), change LICENSE first and then pass the
new identifier with --expect; this tool never rewrites headers.

Scope: code and build/packaging sources (.c, .h, .py, .sh, .js, .spec,
Makefile, Dockerfile).  Documentation, configuration and data files
(.md, .conf, .yaml, .service, .html, LICENSE, ...) are counted as
exempt; widen the scope with --include GLOB if that policy changes.

A header counts as present only inside the first --header-lines lines
(default 30, 0 = whole file), so a tag buried mid-file is reported as
"misplaced" rather than silently accepted.  Expressions are checked
for basic SPDX syntax (AND/OR/WITH, parentheses, LicenseRef-*) and
identifiers outside the small known set below are flagged as unknown,
which catches typos such as "Apache2.0" or "MIT-license".

File discovery uses ``git ls-files`` (tracked plus untracked,
.gitignore respected) when the root is a git worktree, and falls back
to a plain directory walk otherwise; --no-git forces the walk.

Exit status: 0 = audit ran (findings allowed), 1 = --strict and at
least one finding, 2 = usage or I/O error.  Audit mode is the default
so the tool can report on a tree that has no headers yet; --strict is
the CI gate to enable once headers are in place.

Examples:
    python3 tools/spdx-audit.py
    python3 tools/spdx-audit.py --format markdown > /tmp/audit.md
    python3 tools/spdx-audit.py --strict --expect Apache-2.0
    python3 tools/spdx-audit.py --format json src tests
"""

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

DEFAULT_EXPECT = "Apache-2.0"
IN_SCOPE_EXTS = {".c", ".h", ".py", ".sh", ".js", ".spec"}
IN_SCOPE_NAMES = {"Makefile", "Dockerfile"}
SKIP_DIRS = {".git", "__pycache__", "build"}

# Deliberately small: the licenses Magnus itself or its bundled
# third-party components use (see THIRD_PARTY_NOTICES.md), plus the
# common permissive/copyleft identifiers a future component might
# bring.  Anything else is "unknown" so a human looks at it once;
# LicenseRef-* custom identifiers are always accepted.
KNOWN_IDS = {
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "Zlib", "ISC",
    "MPL-2.0", "EPL-2.0", "LGPL-2.1-only", "LGPL-3.0-only",
    "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "Unlicense",
    "CC0-1.0", "BSL-1.0", "OpenSSL", "curl",
}
KNOWN_EXCEPTIONS = {
    "Classpath-exception-2.0", "LLVM-exception", "OpenJDK-assembly-exception-1.0",
}

TAG_RE = re.compile(r"SPDX-License-Identifier:\s*(.+?)\s*$")
COPYRIGHT_RE = re.compile(r"SPDX-FileCopyrightText:\s*(.+?)\s*$")
TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9\-.:+]*")


def validate_expression(expr):
    """Return (problems, unknown_ids) for one SPDX expression string."""
    tokens = TOKEN_RE.findall(expr)
    # Anything the tokenizer skipped (quotes, slashes, ...) is invalid.
    if "".join(tokens) != re.sub(r"\s+", "", expr):
        return ["unparseable characters in expression"], []
    problems, unknown = [], []
    depth = 0
    expect_operand = True
    prev = None
    for tok in tokens:
        if tok == "(":
            if not expect_operand:
                problems.append("'(' after operand without operator")
            depth += 1
        elif tok == ")":
            if expect_operand:
                problems.append("')' without preceding operand")
            depth -= 1
            if depth < 0:
                problems.append("unbalanced ')'")
                depth = 0
            expect_operand = False
        elif tok in ("AND", "OR"):
            if expect_operand:
                problems.append(f"{tok} without preceding operand")
            expect_operand = True
        elif tok == "WITH":
            if expect_operand or prev in (None, "(", "AND", "OR", "WITH"):
                problems.append("WITH without preceding license")
            expect_operand = True
        else:
            if not expect_operand:
                problems.append(f"operand {tok!r} without operator")
            expect_operand = False
            base = tok.rstrip("+")
            if prev == "WITH":
                if base not in KNOWN_EXCEPTIONS:
                    unknown.append(base)
            elif base.startswith("LicenseRef-") or ":LicenseRef-" in base:
                if not re.fullmatch(r"(DocumentRef-[A-Za-z0-9.-]+:)?"
                                    r"LicenseRef-[A-Za-z0-9.-]+", base):
                    problems.append(f"malformed LicenseRef {tok!r}")
            elif base not in KNOWN_IDS:
                unknown.append(base)
        prev = tok
    if depth != 0:
        problems.append("unbalanced '('")
    if expect_operand and tokens:
        problems.append("expression ends with an operator")
    if not tokens:
        problems.append("empty expression")
    return problems, unknown


def in_scope(rel, include_globs):
    if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(Path(rel).name, g)
           for g in include_globs):
        return True
    p = Path(rel)
    return p.name in IN_SCOPE_NAMES or p.suffix in IN_SCOPE_EXTS


def discover(root, paths, use_git):
    """Return sorted relative paths of candidate files under root."""
    if paths:
        found = []
        for raw in paths:
            p = (root / raw)
            if p.is_dir():
                for dirpath, dirnames, filenames in os.walk(p):
                    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                    for name in filenames:
                        found.append(str((Path(dirpath) / name)
                                         .relative_to(root)))
            elif p.is_file():
                found.append(str(p.relative_to(root)))
            else:
                raise FileNotFoundError(raw)
        return sorted(set(found))
    if use_git and (root / ".git").exists():
        try:
            out = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-z",
                 "--cached", "--others", "--exclude-standard"],
                check=True, capture_output=True, timeout=60).stdout
            return sorted({x.decode() for x in out.split(b"\0") if x})
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"warning: git ls-files failed ({exc}); walking tree",
                  file=sys.stderr)
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            found.append(str((Path(dirpath) / name).relative_to(root)))
    return sorted(found)


def audit_file(root, rel, header_lines, expect):
    """Classify one in-scope file; returns a result dict."""
    path = root / rel
    result = {"path": rel, "status": "missing", "expression": None,
              "line": None, "copyright": False, "problems": []}
    try:
        data = path.read_bytes()
    except OSError as exc:
        result["status"] = "unreadable"
        result["problems"].append(str(exc))
        return result
    if b"\0" in data[:8192]:
        result["status"] = "binary"
        return result
    tags = []  # (line_number, expression)
    for lineno, line in enumerate(
            data.decode("utf-8", errors="replace").splitlines(), 1):
        m = TAG_RE.search(line)
        if m:
            # Strip trailing comment closers: /* ... */, <!-- ... -->
            expr = re.sub(r"(\*/|-->)\s*$", "", m.group(1)).strip()
            tags.append((lineno, expr))
        if COPYRIGHT_RE.search(line) and \
                (header_lines == 0 or lineno <= header_lines):
            result["copyright"] = True
    if not tags:
        return result
    in_window = [(n, e) for n, e in tags
                 if header_lines == 0 or n <= header_lines]
    if not in_window:
        result["status"] = "misplaced"
        result["line"], result["expression"] = tags[0]
        result["problems"].append(
            f"tag on line {tags[0][0]}, outside first {header_lines} lines")
        return result
    result["line"], result["expression"] = in_window[0]
    distinct = sorted({re.sub(r"\s+", " ", e) for _, e in in_window})
    if len(distinct) > 1:
        result["problems"].append(
            f"{len(distinct)} different SPDX tags in header: {distinct}")
    problems, unknown = validate_expression(in_window[0][1])
    result["problems"].extend(problems)
    if unknown:
        result["problems"].append(f"unknown license id(s): {unknown}")
    normalized = re.sub(r"\s+", " ", in_window[0][1]).strip()
    if problems:
        result["status"] = "invalid"
    elif expect and normalized not in expect:
        result["status"] = "mismatch"
        result["problems"].append(
            f"expected {' or '.join(expect)}, found {normalized}")
    elif result["problems"]:
        result["status"] = "warning"
    else:
        result["status"] = "ok"
    return result


def run_audit(root, paths, header_lines, expect, include_globs, use_git):
    candidates = discover(root, paths, use_git)
    results, exempt = [], 0
    for rel in candidates:
        if in_scope(rel, include_globs):
            results.append(audit_file(root, rel, header_lines, expect))
        else:
            exempt += 1
    counts = Counter(r["status"] for r in results)
    summary = {
        "scanned": len(candidates),
        "in_scope": len(results),
        "exempt": exempt,
        "ok": counts.get("ok", 0),
        "missing": counts.get("missing", 0),
        "misplaced": counts.get("misplaced", 0),
        "mismatch": counts.get("mismatch", 0),
        "invalid": counts.get("invalid", 0),
        "warning": counts.get("warning", 0),
        "binary": counts.get("binary", 0),
        "unreadable": counts.get("unreadable", 0),
        "with_copyright_tag": sum(1 for r in results if r["copyright"]),
    }
    summary["findings"] = summary["in_scope"] - summary["ok"] \
        - summary["binary"]
    expressions = Counter(r["expression"] for r in results
                          if r["expression"])
    return {"root": str(root), "expect": expect,
            "header_lines": header_lines, "summary": summary,
            "expressions": dict(sorted(expressions.items())),
            "files": results}


def by_directory(report):
    """Per-top-level-directory (in_scope, ok, missing) for summaries."""
    agg = {}
    for r in report["files"]:
        top = r["path"].split("/", 1)[0] if "/" in r["path"] else "(root)"
        row = agg.setdefault(top, Counter())
        row["in_scope"] += 1
        row[r["status"]] += 1
    return agg


def render_text(report, summary_only):
    s = report["summary"]
    lines = [
        f"SPDX audit of {report['root']}",
        f"expected: {' or '.join(report['expect']) or '(any)'}; "
        f"header window: first {report['header_lines']} lines"
        if report["header_lines"] else "header window: whole file",
        f"scanned {s['scanned']} files: {s['in_scope']} in scope, "
        f"{s['exempt']} exempt",
        f"ok {s['ok']}, missing {s['missing']}, "
        f"misplaced {s['misplaced']}, mismatch {s['mismatch']}, "
        f"invalid {s['invalid']}, warning {s['warning']}, "
        f"binary {s['binary']}, unreadable {s['unreadable']}",
        f"SPDX-FileCopyrightText present in {s['with_copyright_tag']} "
        "in-scope files",
    ]
    if report["expressions"]:
        lines.append("expressions found: " + ", ".join(
            f"{e} x{n}" for e, n in report["expressions"].items()))
    if not summary_only:
        for status in ("missing", "misplaced", "mismatch", "invalid",
                       "warning", "unreadable"):
            group = [r for r in report["files"] if r["status"] == status]
            if group:
                lines.append(f"\n{status} ({len(group)}):")
                for r in group:
                    detail = "; ".join(r["problems"])
                    lines.append(f"  {r['path']}"
                                 + (f" -- {detail}" if detail else ""))
    lines.append(f"\nfindings: {s['findings']}")
    return "\n".join(lines) + "\n"


def render_markdown(report, summary_only):
    s = report["summary"]
    lines = [
        "## Audit summary",
        "",
        f"- Files scanned: {s['scanned']} "
        f"({s['in_scope']} in scope, {s['exempt']} exempt)",
        f"- Expected expression: "
        f"{', '.join('`' + e + '`' for e in report['expect']) or '(any)'}",
        f"- Header window: first {report['header_lines']} lines"
        if report["header_lines"] else "- Header window: whole file",
        f"- OK: {s['ok']} / missing: {s['missing']} / "
        f"misplaced: {s['misplaced']} / mismatch: {s['mismatch']} / "
        f"invalid: {s['invalid']} / warning: {s['warning']}",
        f"- `SPDX-FileCopyrightText` present: {s['with_copyright_tag']} "
        "in-scope files",
        "",
        "| Directory | In scope | OK | Missing | Other findings |",
        "|---|---:|---:|---:|---:|",
    ]
    for top, row in sorted(by_directory(report).items()):
        other = row["in_scope"] - row["ok"] - row["missing"] \
            - row["binary"]
        lines.append(f"| `{top}` | {row['in_scope']} | {row['ok']} | "
                     f"{row['missing']} | {other} |")
    if report["expressions"]:
        lines += ["", "Expressions found:", ""]
        lines += [f"- `{e}` x{n}" for e, n in report["expressions"].items()]
    if not summary_only:
        for status in ("missing", "misplaced", "mismatch", "invalid",
                       "warning", "unreadable"):
            group = [r for r in report["files"] if r["status"] == status]
            if group:
                lines += ["", f"### {status.capitalize()} ({len(group)})",
                          ""]
                for r in group:
                    detail = "; ".join(r["problems"])
                    lines.append(f"- `{r['path']}`"
                                 + (f" -- {detail}" if detail else ""))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Audit SPDX-License-Identifier headers.")
    ap.add_argument("paths", nargs="*",
                    help="files/dirs under --root (default: whole tree)")
    ap.add_argument("--root", default=".",
                    help="tree root (default: current directory)")
    ap.add_argument("--expect", action="append", metavar="EXPR",
                    help="acceptable expression; repeat for alternatives "
                         f"(default: {DEFAULT_EXPECT})")
    ap.add_argument("--any", action="store_true",
                    help="accept any well-formed expression")
    ap.add_argument("--header-lines", type=int, default=30,
                    help="tag must appear within first N lines "
                         "(default 30, 0 = whole file)")
    ap.add_argument("--include", action="append", default=[],
                    metavar="GLOB",
                    help="also audit files matching GLOB (repeatable)")
    ap.add_argument("--format", choices=("text", "json", "markdown"),
                    default="text")
    ap.add_argument("--summary-only", action="store_true",
                    help="omit per-file finding lists")
    ap.add_argument("--strict", action="store_true",
                    help="exit 1 when any finding exists (CI gate)")
    ap.add_argument("--no-git", action="store_true",
                    help="walk the filesystem instead of git ls-files")
    args = ap.parse_args(argv)
    if args.header_lines < 0:
        ap.error("--header-lines must be >= 0")
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 2
    expect = [] if args.any else (
        [re.sub(r"\s+", " ", e).strip() for e in args.expect]
        if args.expect else [DEFAULT_EXPECT])
    try:
        report = run_audit(root, args.paths, args.header_lines, expect,
                           args.include, use_git=not args.no_git)
    except FileNotFoundError as exc:
        print(f"error: path not found under root: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        out = dict(report)
        if args.summary_only:
            out.pop("files")
        print(json.dumps(out, indent=2, sort_keys=True))
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(report, args.summary_only))
    else:
        sys.stdout.write(render_text(report, args.summary_only))
    if args.strict and report["summary"]["findings"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
