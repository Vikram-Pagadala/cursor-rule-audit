import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import cursor_rule_audit as tool


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.rules = self.root / ".cursor" / "rules"
        self.rules.mkdir(parents=True)

    def rule(self, name, data):
        path = self.rules / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        return path

    def source(self, name):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("not read by audit", encoding="utf-8")
        return path

    def codes(self):
        return {finding.code for finding in tool.audit(self.root).findings}

    def test_modes_and_match_count(self):
        self.source("src/a.py")
        self.source("src/sub/b.py")
        self.source("src/sub/b.md")
        self.rule("always.mdc", "---\nalwaysApply: true\n---\nAlways\n")
        self.rule("manual.mdc", "---\nalwaysApply: false\n---\nManual\n")
        self.rule("smart.mdc", "---\ndescription: \"Data models\"\n---\nSmart\n")
        self.rule("scoped.mdc", "---\nglobs: 'src/**/*.py, src/a.py'\n---\nScoped\n")
        report = tool.audit(self.root)
        self.assertEqual({r.name: r.suggested_mode for r in report.rules},
                         {"always": "always", "manual": "manual", "smart": "description-based",
                          "scoped": "file-scoped"})
        rule = next(r for r in report.rules if r.name == "scoped")
        self.assertEqual(rule.matched_files, 2)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.inventory_files, 3)

    def test_malformed_frontmatter(self):
        self.rule("a.mdc", "no frontmatter")
        self.rule("b.mdc", "---\nglobs: src/*.py")
        self.rule("c.mdc", "---\nalwaysApply: maybe\n---\nBody")
        self.rule("d.mdc", "---\nglobs: a\nglobs: b\n---\nBody")
        self.rule("e.mdc", "---\nglobs:\n - a\n---\nBody")
        self.assertTrue({"MISSING_FRONTMATTER", "UNCLOSED_FRONTMATTER", "INVALID_BOOLEAN",
                         "DUPLICATE_KEY", "UNSUPPORTED_METADATA"} <= self.codes())

    def test_duplicate_rule_name_casefold(self):
        self.rule("one/Rule.mdc", "---\nalwaysApply: false\n---\nOne")
        self.rule("two/rule.mdc", "---\nalwaysApply: false\n---\nTwo")
        report = tool.audit(self.root)
        self.assertEqual(sum(f.code == "DUPLICATE_NAME" for f in report.findings), 2)

    def test_unmatched_unknown_and_empty(self):
        self.rule("a.mdc", "---\nglobs: src/**/*.ts\nmeta: new\n---\n")
        self.assertTrue({"UNMATCHED_GLOB", "UNKNOWN_KEY", "EMPTY_BODY"} <= self.codes())

    def test_warning_for_duplicate_glob_and_always(self):
        self.rule("a.mdc", "---\nalwaysApply: true\nglobs: src/*.py,src/*.py\n---\nRule")
        self.assertEqual(self.codes(), {"DUPLICATE_GLOB", "ALWAYS_WITH_GLOBS"})

    def test_excluded_generated_directories(self):
        self.source("node_modules/example/a.js")
        self.source(".git/a.js")
        self.rule("a.mdc", "---\nglobs: '**/*.js'\n---\nRule")
        self.assertIn("UNMATCHED_GLOB", self.codes())
        self.assertEqual(tool.audit(self.root).inventory_files, 0)

    def test_invalid_globs(self):
        for i, pattern in enumerate(["../outside", "/etc/passwd", "C:/a", "foo/{a,b}", "foo/**bar"]):
            self.rule(f"{i}.mdc", f"---\nglobs: '{pattern}'\n---\nRule")
        self.assertEqual(sum(f.code == "UNSUPPORTED_GLOB" for f in tool.audit(self.root).findings), 6)

    def test_invalid_utf8_and_cap(self):
        (self.rules / "bad.mdc").write_bytes(b"\xff")
        (self.rules / "huge.mdc").write_bytes(b"x" * (tool.MAX_RULE_BYTES + 1))
        self.assertTrue({"RULE_UNREADABLE", "RULE_TOO_LARGE"} <= self.codes())

    def test_long_body_and_bom(self):
        self.rule("a.mdc", "\ufeff---\nalwaysApply: false\n---\n" + "text\n" * 501)
        self.assertIn("LONG_BODY", self.codes())

    def test_empty_and_no_rules(self):
        self.assertIn("NO_RULES", self.codes())
        self.rules.rmdir()
        self.assertIn("NO_RULES", self.codes())

    def test_inventory_incomplete_does_not_claim_unmatched(self):
        self.rule("a.mdc", "---\nglobs: no-match\n---\nRule")
        self.source("more")
        self.source("still-more")
        with patch.object(tool, "MAX_ENTRIES", 2):
            report = tool.audit(self.root)
        self.assertFalse(report.inventory_complete)
        self.assertNotIn("UNMATCHED_GLOB", {f.code for f in report.findings})
        self.assertIsNone(report.rules[0].matched_files)

    def test_symlinks_never_followed(self):
        outside = self.root / "outside.mdc"
        outside.write_text("not a valid rule")
        try:
            (self.rules / "link.mdc").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        report = tool.audit(self.root)
        self.assertEqual(report.rules, [])
        self.assertIn("SKIPPED_SYMLINK", {f.code for f in report.findings})

    def test_symlink_rule_root_never_followed(self):
        self.rules.rmdir()
        outside = self.root / "outside"
        outside.mkdir()
        try:
            self.rules.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        self.assertEqual(self.codes(), {"UNSAFE_RULES_PATH"})

    def test_cli_json_exit_and_redaction(self):
        self.rule("a.mdc", "---\nglobs: nothing\n---\nPRIVATE RULE BODY")
        for strict in (False, True):
            result = subprocess.run([sys.executable, str(Path(tool.__file__)), str(self.root),
                                     "--format", "json", *(["--strict"] if strict else [])],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, int(strict))
            self.assertNotIn("PRIVATE RULE BODY", result.stdout)
            self.assertNotIn(str(self.root), result.stdout)
            self.assertEqual(json.loads(result.stdout)["summary"]["warnings"], 1)

    def test_summary_by_code_aggregates_sorted_codes(self):
        self.rule("a.mdc", "missing metadata")
        self.rule("b.mdc", "also missing metadata")
        self.rule("c.mdc", "---\nglobs: nothing\n---\nRule")
        args = [sys.executable, str(Path(tool.__file__)), str(self.root)]
        normal = subprocess.run(args, capture_output=True, text=True)
        summary = subprocess.run(args + ["--summary-by-code"], capture_output=True, text=True)
        self.assertEqual(normal.returncode, 1)
        self.assertEqual(summary.returncode, normal.returncode)
        self.assertEqual(summary.stdout, normal.stdout + "Findings by code:\n"
                         "MISSING_FRONTMATTER: 2\nUNMATCHED_GLOB: 1\n")

    def test_summary_by_code_zero_and_json_unchanged(self):
        self.rule("a.mdc", "---\nalwaysApply: false\n---\nManual")
        args = [sys.executable, str(Path(tool.__file__)), str(self.root)]
        normal = subprocess.run(args, capture_output=True, text=True)
        summary = subprocess.run(args + ["--summary-by-code"], capture_output=True, text=True)
        self.assertEqual(summary.returncode, 0, summary.stderr)
        self.assertEqual(summary.stdout, normal.stdout + "Findings by code:\nNone\n")
        json_args = args + ["--format", "json"]
        before = subprocess.run(json_args, capture_output=True, text=True)
        after = subprocess.run(json_args + ["--summary-by-code"], capture_output=True, text=True)
        self.assertEqual(after.returncode, before.returncode)
        self.assertEqual(after.stdout, before.stdout)

    def test_cli_errors(self):
        self.rule("bad.mdc", "bad")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tool.main([str(self.root)]), 1)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            tool.main([str(self.root / "missing")])
        self.assertEqual(exc.exception.code, 2)

    def test_comparison_budget(self):
        self.source("src/a.py")
        self.rule("a.mdc", "---\nglobs: '*.py, src/*.py'\n---\nRule")
        with patch.object(tool, "MAX_PATTERN_COMPARISONS", 1):
            report = tool.audit(self.root)
        self.assertFalse(report.coverage_complete)
        self.assertIsNone(report.rules[0].matched_files)
        self.assertIn("COVERAGE_LIMIT", {f.code for f in report.findings})

    def test_documented_supported_globs(self):
        examples = [
            ("src/*.py", ["src/a.py"], ["src/nested/a.py"]),
            ("src/**/test?.py", ["src/test1.py", "src/unit/test2.py"], ["src/test10.py"]),
            ("**/*.md", ["README.md", "docs/guide.md"], ["README.MD"]),
            ("docs/v1.0+guide.md", ["docs/v1.0+guide.md"], ["docs/v1X0guide.md"]),
            ("assets/hello world.txt", ["assets/hello world.txt"], ["assets/hello-world.txt"]),
        ]
        for pattern, matches, misses in examples:
            with self.subTest(pattern=pattern):
                self.assertIsNone(tool.valid_pattern(pattern))
                for path in matches:
                    with self.subTest(path=path):
                        self.assertTrue(tool.glob_matches(pattern, path))
                for path in misses:
                    with self.subTest(path=path):
                        self.assertFalse(tool.glob_matches(pattern, path))

    def test_documented_unsupported_globs(self):
        examples = [
            ("../outside.py", "path segments"),
            (r"src\*.py", "backslash separator"),
            ("src/[ab].py", "bracket"),
            ("src/**.py", "complete path segment"),
            ("!src/*.py", "positive, workspace-relative"),
        ]
        for pattern, reason in examples:
            with self.subTest(pattern=pattern):
                self.assertIn(reason, tool.valid_pattern(pattern))

    def test_segment_matching(self):
        examples = [
            ("*.py", "a.py", True), ("*.py", "src/a.py", False),
            ("**/*.py", "a.py", True), ("**/*.py", "src/a.py", True),
            ("src/**/a.py", "src/a.py", True), ("src/**/a.py", "src/sub/a.py", True),
            ("src/**", "src/a.py", True), ("src/**", "source/a.py", False),
            ("src/?.py", "src/a.py", True), ("src/?.py", "src/ab.py", False),
            ("**/**/a.py", "src/a.py", True), ("**/a.py", "src/A.py", False),
        ]
        for pattern, path, expected in examples:
            with self.subTest(pattern=pattern, path=path):
                self.assertEqual(tool.glob_matches(pattern, path), expected)


if __name__ == "__main__":
    unittest.main()
