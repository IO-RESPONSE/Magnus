# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 IORESPONSE
"""Unit tests for tools/spdx-audit.py (stdlib only, no build needed).

Run directly: python3 tests/test-spdx-audit.py
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "spdx-audit.py"
EXPECT = "Apache-2.0"


def run_tool(root, *args):
    return subprocess.run(
        [sys.executable, str(TOOL), "--root", str(root), *args],
        capture_output=True, text=True, timeout=60, shell=False)


class SpdxAuditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, content):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
        return path

    def audit_json(self, *args):
        proc = run_tool(self.root, "--format", "json", *args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_ok_header_passes_strict(self):
        self.write("src/a.c", f"// SPDX-License-Identifier: {EXPECT}\n"
                              "int main(void) { return 0; }\n")
        proc = run_tool(self.root, "--strict")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = self.audit_json()
        self.assertEqual(report["summary"]["ok"], 1)
        self.assertEqual(report["summary"]["findings"], 0)

    def test_missing_is_finding_but_audit_mode_exits_zero(self):
        self.write("src/a.c", "int x;\n")
        self.assertEqual(run_tool(self.root).returncode, 0)
        self.assertEqual(run_tool(self.root, "--strict").returncode, 1)
        report = self.audit_json()
        self.assertEqual(report["files"][0]["status"], "missing")

    def test_shebang_script_header_on_second_line(self):
        self.write("run.sh", f"#!/bin/sh\n# SPDX-License-Identifier: "
                             f"{EXPECT}\nexit 0\n")
        self.assertEqual(self.audit_json()["summary"]["ok"], 1)

    def test_block_comment_closer_is_stripped(self):
        self.write("a.h", f"/* SPDX-License-Identifier: {EXPECT} */\n")
        self.assertEqual(self.audit_json()["summary"]["ok"], 1)

    def test_mismatch_against_expect_and_any_override(self):
        self.write("a.c", "// SPDX-License-Identifier: MIT\n")
        report = self.audit_json()
        self.assertEqual(report["files"][0]["status"], "mismatch")
        self.assertEqual(self.audit_json("--any")["summary"]["ok"], 1)
        self.assertEqual(
            self.audit_json("--expect", "MIT")["summary"]["ok"], 1)
        # Repeated --expect accepts either alternative.
        self.assertEqual(self.audit_json(
            "--expect", EXPECT, "--expect", "MIT")["summary"]["ok"], 1)

    def test_misplaced_tag_outside_header_window(self):
        body = "\n".join(f"// filler {i}" for i in range(40))
        self.write("a.c", f"{body}\n// SPDX-License-Identifier: {EXPECT}\n")
        report = self.audit_json()
        self.assertEqual(report["files"][0]["status"], "misplaced")
        self.assertEqual(report["files"][0]["line"], 41)
        self.assertEqual(
            self.audit_json("--header-lines", "0")["summary"]["ok"], 1)

    def test_invalid_expressions(self):
        for i, expr in enumerate(
                ["MIT AND", "(MIT", "MIT OR OR Apache-2.0", "MIT Apache-2.0",
                 "LicenseRef-", "WITH MIT"]):
            self.write(f"f{i}.c", f"// SPDX-License-Identifier: {expr}\n")
        report = self.audit_json("--any")
        self.assertEqual(report["summary"]["invalid"], 6, report["files"])

    def test_compound_and_with_expressions_are_valid(self):
        self.write("a.c", "// SPDX-License-Identifier: "
                          "Apache-2.0 AND (MIT OR Zlib)\n")
        self.write("b.c", "// SPDX-License-Identifier: "
                          "GPL-2.0-only WITH Classpath-exception-2.0\n")
        self.assertEqual(self.audit_json("--any")["summary"]["ok"], 2)

    def test_unknown_id_is_warning_and_fails_strict(self):
        self.write("a.c", "// SPDX-License-Identifier: Apache2.0\n")
        report = self.audit_json("--any")
        self.assertEqual(report["files"][0]["status"], "warning")
        self.assertIn("unknown", report["files"][0]["problems"][0])
        self.assertEqual(
            run_tool(self.root, "--any", "--strict").returncode, 1)

    def test_duplicate_different_tags_warn(self):
        self.write("a.c", f"// SPDX-License-Identifier: {EXPECT}\n"
                          "// SPDX-License-Identifier: MIT\n")
        report = self.audit_json()
        self.assertEqual(report["files"][0]["status"], "warning")

    def test_scope_and_exempt_files(self):
        for name in ["Makefile", "Dockerfile", "pkg.spec", "x.py", "x.js"]:
            self.write(name, "content\n")
        for name in ["README.md", "app.conf", "compose.yaml",
                     "unit.service", "index.html", "LICENSE"]:
            self.write(name, "content\n")
        report = self.audit_json()
        self.assertEqual(report["summary"]["in_scope"], 5)
        self.assertEqual(report["summary"]["exempt"], 6)
        self.assertEqual(report["summary"]["missing"], 5)

    def test_include_glob_widens_scope(self):
        self.write("README.md", "docs\n")
        report = self.audit_json("--include", "*.md")
        self.assertEqual(report["summary"]["in_scope"], 1)
        self.assertEqual(report["summary"]["missing"], 1)

    def test_binary_in_scope_file_is_not_a_finding(self):
        self.write("blob.c", b"\x00\x01\x02binary")
        report = self.audit_json()
        self.assertEqual(report["summary"]["binary"], 1)
        self.assertEqual(report["summary"]["findings"], 0)
        self.assertEqual(run_tool(self.root, "--strict").returncode, 0)

    def test_copyright_tag_counted_separately(self):
        self.write("a.c", f"// SPDX-License-Identifier: {EXPECT}\n"
                          "// SPDX-FileCopyrightText: 2026 IORESPONSE\n")
        self.write("b.c", f"// SPDX-License-Identifier: {EXPECT}\n")
        report = self.audit_json()
        self.assertEqual(report["summary"]["with_copyright_tag"], 1)
        self.assertEqual(report["summary"]["ok"], 2)

    def test_markdown_and_summary_only_output(self):
        self.write("src/missing.c", "int x;\n")
        proc = run_tool(self.root, "--format", "markdown")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("## Audit summary", proc.stdout)
        self.assertIn("`src/missing.c`", proc.stdout)
        self.assertIn("| `src` | 1 | 0 | 1 | 0 |", proc.stdout)
        proc = run_tool(self.root, "--summary-only")
        self.assertNotIn("missing.c", proc.stdout)
        self.assertIn("findings: 1", proc.stdout)

    def test_explicit_path_argument_limits_scan(self):
        self.write("src/a.c", "int x;\n")
        self.write("tests/b.c", "int y;\n")
        report = self.audit_json("src")
        self.assertEqual([f["path"] for f in report["files"]],
                         ["src/a.c"])
        proc = run_tool(self.root, "no-such-dir")
        self.assertEqual(proc.returncode, 2)

    def test_git_mode_respects_gitignore(self):
        subprocess.run(["git", "init", "-q", str(self.root)],
                       check=True, timeout=60, shell=False)
        self.write(".gitignore", "ignored.c\n")
        self.write("kept.c", "int x;\n")
        self.write("ignored.c", "int y;\n")
        report = self.audit_json()
        self.assertEqual([f["path"] for f in report["files"]], ["kept.c"])
        # --no-git walks everything, including the ignored file.
        report = self.audit_json("--no-git")
        self.assertEqual(report["summary"]["in_scope"], 2)

    def test_tool_itself_carries_expected_header(self):
        proc = subprocess.run(
            [sys.executable, str(TOOL), "--root", str(ROOT), "--strict",
             "tools/spdx-audit.py", "tests/test-spdx-audit.py"],
            capture_output=True, text=True, timeout=60, shell=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
