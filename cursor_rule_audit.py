"""Offline, read-only linter for Cursor-style .mdc project rules."""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import re
import stat
from typing import Optional

MAX_RULE_BYTES = 128 * 1024
MAX_RULES = 1000
MAX_ENTRIES = 20000
MAX_PATTERNS_PER_RULE = 128
MAX_PATTERN_COMPARISONS = 500000
SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".cursor", ".venv", "venv", "node_modules",
    "__pycache__", ".tox", ".cache", "dist", "build",
})
KEYS = frozenset({"description", "alwaysApply", "globs"})
KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):(?:\s*(.*))?$")


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    path: str
    line: int
    message: str


@dataclass
class Rule:
    path: str
    name: str
    suggested_mode: str = "unknown"
    body_lines: int = 0
    glob_count: int = 0
    matched_files: Optional[int] = None


@dataclass
class Report:
    rules: list[Rule] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    inventory_complete: bool = True
    inventory_files: int = 0
    coverage_complete: bool = True
    pattern_comparisons: int = 0

    def add(self, severity: str, code: str, path: str, line: int, message: str) -> None:
        self.findings.append(Finding(severity, code, path, line, message))

    def as_dict(self) -> dict:
        data = asdict(self)
        data["schema_version"] = 1
        data["summary"] = {
            "rules": len(self.rules),
            "errors": sum(f.severity == "error" for f in self.findings),
            "warnings": sum(f.severity == "warning" for f in self.findings),
        }
        return data


def relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def safe_plain(value: str) -> str:
    """Support explicit scalar subset rather than silently pretending to parse YAML."""
    if not value:
        return ""
    if value.startswith('"'):
        decoded = json.loads(value)
        if not isinstance(decoded, str):
            raise ValueError("expected string")
        return decoded
    if value.startswith("'"):
        if not value.endswith("'") or len(value) < 2:
            raise ValueError("unterminated quote")
        inner = value[1:-1]
        if re.search(r"(?<!')'(?!')", inner):
            raise ValueError("invalid single-quoted value")
        return inner.replace("''", "'")
    if value.startswith(("|", ">", "{", "[", "&", "!", "*", "@", "`")):
        # Leading '*' is a common actual glob scalar. Handle it separately below.
        if not value.startswith("*"):
            raise ValueError("unsupported scalar style")
    return value


def parse_frontmatter(lines: list[str], path: str, report: Report) -> tuple[dict[str, tuple[str, int]], list[str]]:
    if not lines or lines[0].strip() != "---":
        report.add("error", "MISSING_FRONTMATTER", path, 1, "Expected an opening --- delimiter.")
        return {}, []
    end = next((i for i, line in enumerate(lines[1:], 1) if line.strip() == "---"), None)
    if end is None:
        report.add("error", "UNCLOSED_FRONTMATTER", path, 1, "Expected a closing --- delimiter.")
        return {}, []
    fields: dict[str, tuple[str, int]] = {}
    for i, line in enumerate(lines[1:end], 2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = KEY_RE.fullmatch(line)
        if not match:
            report.add("error", "UNSUPPORTED_METADATA", path, i,
                       "Expected a single-line key: value entry. Complex YAML is not supported.")
            continue
        key, value = match.group(1), match.group(2) or ""
        value = value.strip()
        if key in fields:
            report.add("error", "DUPLICATE_KEY", path, i, f"Repeated metadata field {key!r}.")
            continue
        fields[key] = (value, i)
        if key not in KEYS:
            report.add("warning", "UNKNOWN_KEY", path, i, "Unrecognized metadata field; review manually.")
    return fields, lines[end + 1:]


def split_globs(raw: str) -> list[str]:
    """Support a single scalar or comma-separated patterns, including a quoted scalar."""
    if not raw:
        return []
    value = safe_plain(raw)
    if not value.strip():
        return []
    parts = [part.strip() for part in value.split(",")]
    if any(not part for part in parts):
        raise ValueError("empty pattern")
    return parts


def valid_pattern(pattern: str) -> Optional[str]:
    if any(ord(c) < 32 for c in pattern):
        return "Control characters are not supported."
    if pattern.startswith(("/", "\\", "~", "!")) or re.match(r"^[A-Za-z]:", pattern):
        return "Use a positive, workspace-relative pattern."
    if "\\" in pattern:
        return "Use / rather than a backslash separator."
    if any(part in ("", ".", "..") for part in pattern.split("/")):
        return "Empty, . and .. path segments are not supported."
    if any(c in pattern for c in "{}[]()"):
        return "Brace, bracket and extended glob syntax is outside this linter's subset."
    if any("**" in part and part != "**" for part in pattern.split("/")):
        return "Recursive ** must occupy a complete path segment."
    if len(pattern) > 512 or len(pattern.split("/")) > 64:
        return "Pattern exceeds this linter's size limit."
    return None


def glob_matches(pattern: str, path: str) -> bool:
    """Segment-wise glob: * and ? never cross /, a ** segment can match zero or more."""
    candidates = path.split("/")
    states = {0}
    for segment in pattern.split("/"):
        if segment == "**":
            if not states:
                return False
            states = set(range(min(states), len(candidates) + 1))
        else:
            states = {i + 1 for i in states if i < len(candidates)
                      and fnmatchcase(candidates[i], segment)}
    return len(candidates) in states


def scan_paths(root: Path, start: Path, report: Report, *, rule_scan: bool) -> list[Path]:
    """Walk sorted regular-file names; do not follow directory or file symlinks."""
    found: list[Path] = []
    pending = [start]
    entries = 0
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as children:
                batch = []
                for entry in children:
                    entries += 1
                    if entries > MAX_ENTRIES:
                        report.add("warning", "SCAN_LIMIT", relative(directory, root), 0,
                                   "Entry budget exhausted; audit may be incomplete.")
                        report.inventory_complete = False
                        return found
                    batch.append(entry)
            for entry in sorted(batch, key=lambda e: e.name):
                path = Path(entry.path)
                if entry.is_symlink():
                    if rule_scan:
                        report.add("warning", "SKIPPED_SYMLINK", relative(path, root), 0,
                                   "Symlink not followed.")
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in SKIP_DIRS:
                        pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    if not rule_scan or path.suffix == ".mdc":
                        found.append(path)
                        if rule_scan and len(found) >= MAX_RULES:
                            report.add("warning", "RULE_LIMIT", relative(directory, root), 0,
                                       "Rule budget reached; audit may be incomplete.")
                            return found
        except OSError:
            report.add("warning", "DIRECTORY_UNREADABLE", relative(directory, root), 0,
                       "Could not enumerate directory.")
            report.inventory_complete = False
    return sorted(found)


def read_rule(path: Path, root: Path, inventory: list[str], report: Report) -> Rule:
    label = relative(path, root)
    rule = Rule(label, path.stem)
    try:
        # Explicitly refuse symlinks and special files before opening.
        if not stat.S_ISREG(path.lstat().st_mode):
            raise OSError("not regular")
        with path.open("rb") as source:
            raw = source.read(MAX_RULE_BYTES + 1)
        if len(raw) > MAX_RULE_BYTES:
            report.add("error", "RULE_TOO_LARGE", label, 0, "Rule exceeds the 128 KiB read limit.")
            return rule
        lines = raw.decode("utf-8-sig").splitlines()
    except (OSError, UnicodeError):
        report.add("error", "RULE_UNREADABLE", label, 0, "Rule must be a readable regular UTF-8 file.")
        return rule
    error_count = sum(f.severity == "error" for f in report.findings)
    fields, body = parse_frontmatter(lines, label, report)
    if sum(f.severity == "error" for f in report.findings) != error_count:
        return rule
    rule.body_lines = len(body)
    if not any(line.strip() for line in body):
        report.add("warning", "EMPTY_BODY", label, 0, "Rule has no instruction body.")
    if len(body) > 500:
        report.add("warning", "LONG_BODY", label, 0, "Rule exceeds the suggested 500-line review threshold.")

    raw_always, line = fields.get("alwaysApply", ("false", 0))
    always = raw_always == "true"
    if raw_always not in ("true", "false"):
        report.add("error", "INVALID_BOOLEAN", label, line, "alwaysApply must be true or false, unquoted.")
        return rule
    description = ""
    if "description" in fields:
        raw_value, line = fields["description"]
        try:
            description = safe_plain(raw_value).strip()
        except (ValueError, json.JSONDecodeError):
            report.add("error", "INVALID_DESCRIPTION", label, line,
                       "Use a plain, single-quoted or JSON-compatible double-quoted description.")
    globs: list[str] = []
    if "globs" in fields:
        raw_globs, line = fields["globs"]
        try:
            globs = split_globs(raw_globs)
        except (ValueError, json.JSONDecodeError):
            report.add("error", "INVALID_GLOBS", label, line,
                       "Use a scalar or comma-separated patterns; no complex YAML.")
    rule.glob_count = len(globs)
    if len(globs) > MAX_PATTERNS_PER_RULE:
        report.add("error", "TOO_MANY_GLOBS", label, fields["globs"][1],
                   "Rule exceeds the 128-pattern limit.")
        report.coverage_complete = False
        return rule
    rule.suggested_mode = ("always" if always else "file-scoped" if globs else
                           "description-based" if description else "manual")
    if always and globs:
        report.add("warning", "ALWAYS_WITH_GLOBS", label, fields["globs"][1],
                   "alwaysApply is true while globs are set; check intended scope.")
    if not globs:
        return rule
    line = fields["globs"][1]
    matched: set[str] = set()
    any_invalid = False
    counts = Counter(globs)
    for index, pattern in enumerate(dict.fromkeys(globs), 1):
        reason = valid_pattern(pattern)
        if reason:
            report.add("error", "UNSUPPORTED_GLOB", label, line, f"Pattern {index}: {reason}")
            any_invalid = True
            continue
        if counts[pattern] > 1:
            report.add("warning", "DUPLICATE_GLOB", label, line, f"Pattern {index} is repeated.")
        if report.pattern_comparisons + len(inventory) > MAX_PATTERN_COMPARISONS:
            report.add("warning", "COVERAGE_LIMIT", label, line,
                       "Comparison budget exhausted; remaining coverage is unknown.")
            report.coverage_complete = False
            return rule
        report.pattern_comparisons += len(inventory)
        hits = {path for path in inventory if glob_matches(pattern, path)}
        matched.update(hits)
        if not hits and report.inventory_complete and not always:
            report.add("warning", "UNMATCHED_GLOB", label, line,
                       f"Pattern {index} matches no inventoried files.")
    if not any_invalid and report.inventory_complete:
        rule.matched_files = len(matched)
    return rule


def audit(root: Path) -> Report:
    report = Report()
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Workspace must be a directory.")
    cursor = root / ".cursor"
    rules_path = cursor / "rules"
    if cursor.is_symlink() or rules_path.is_symlink():
        report.add("error", "UNSAFE_RULES_PATH", ".cursor/rules", 0,
                   "Rule root must not be a symbolic link.")
        return report
    if not rules_path.is_dir():
        report.add("warning", "NO_RULES", ".cursor/rules", 0, "No .cursor/rules directory found.")
        return report
    paths = scan_paths(root, rules_path, report, rule_scan=True)
    inventory = [relative(p, root) for p in scan_paths(root, root, report, rule_scan=False)]
    report.inventory_files = len(inventory)
    if not paths:
        report.add("warning", "NO_RULES", ".cursor/rules", 0, "No .mdc project rules found.")
    for path in paths:
        report.rules.append(read_rule(path, root, inventory, report))
    names = Counter(r.name.casefold() for r in report.rules)
    for rule in report.rules:
        if names[rule.name.casefold()] > 1:
            report.add("warning", "DUPLICATE_NAME", rule.path, 0,
                       "Another .mdc file has the same case-insensitive stem.")
    report.findings.sort(key=lambda f: (f.path, f.line, f.code))
    return report


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, help="Explicit local workspace to audit")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--summary-by-code", action="store_true",
                        help="Append counts by finding code to text output (ignored for JSON)")
    parser.add_argument("--strict", action="store_true", help="Fail on warnings as well as errors")
    args = parser.parse_args(argv)
    try:
        report = audit(args.workspace)
    except (OSError, ValueError):
        parser.error("workspace must be an existing, readable directory")
    data = report.as_dict()
    if args.format == "json":
        print(json.dumps(data, indent=2, ensure_ascii=True))
    else:
        for rule in report.rules:
            match_count = "unknown" if rule.matched_files is None else str(rule.matched_files)
            print(f"{rule.path!r}: {rule.suggested_mode}; {rule.glob_count} patterns; {match_count} matches")
        for finding in report.findings:
            print(f"{finding.severity.upper()} {finding.code} {finding.path!r}:{finding.line} {finding.message}")
        counts = data["summary"]
        print(f"{counts['rules']} rules | {counts['errors']} errors | {counts['warnings']} warnings")
        if args.summary_by_code:
            print("Findings by code:")
            by_code = Counter(finding.code for finding in report.findings)
            for code, count in sorted(by_code.items()):
                print(f"{code}: {count}")
            if not by_code:
                print("None")
    return int(bool(data["summary"]["errors"] or (args.strict and data["summary"]["warnings"])))


if __name__ == "__main__":
    raise SystemExit(main())
