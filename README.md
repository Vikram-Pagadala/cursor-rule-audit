# Cursor Rule Audit

**Catch broken or stale project-rule metadata before it reaches a coding agent.**

Cursor Rule Audit is an independent, offline Python command-line tool designed for projects using the Cursor-style `.cursor/rules/*.mdc` format. It walks only an explicitly chosen workspace and compares rule patterns with local paths. It never starts an AI agent, executes a rule, opens source-file contents, or sends anything to a service.

## Quick start

Python 3.10+; no API key, network calls or dependencies required.

```sh
git clone https://github.com/Vikram-Pagadala/cursor-rule-audit.git
cd cursor-rule-audit
python cursor_rule_audit.py examples/workspace
```

The included example produces:

```text
'.cursor/rules/project.mdc': always; 0 patterns; unknown matches
'.cursor/rules/python.mdc': file-scoped; 1 patterns; 1 matches
'.cursor/rules/retired.mdc': file-scoped; 1 patterns; 0 matches
WARNING UNMATCHED_GLOB '.cursor/rules/retired.mdc':2 Pattern 1 matches no inventoried files.
3 rules | 0 errors | 1 warnings
```

The stale rule is a useful review signal: `legacy/` is absent from this fixture.

## Audit your workspace

```sh
python cursor_rule_audit.py /path/to/repository
python cursor_rule_audit.py /path/to/repository --strict --format json
python -m unittest discover -s tests -v
```

JSON output includes schema version, relative rule paths, heuristic mode, pattern count, union coverage count, findings and inventory status. Relative filenames are included, but rule bodies and actual glob strings are not reproduced. Inspect output before posting to public issues.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | No errors (warnings allowed by default) |
| 1 | Findings include an error, or any warning under `--strict` |
| 2 | Invalid command-line arguments or workspace |

Append `--summary-by-code` to text output to show each error/warning code and its count, sorted by code (or `None` if there are no findings). The flag leaves JSON output and exit codes unchanged.

Use strict mode in CI when all findings must be reviewed. The default mode allows adopting the tool while working through existing warnings. There is no automatic rewrite.

## What the audit checks

- Missing or unclosed frontmatter, duplicate metadata keys, invalid `alwaysApply` boolean, and unsupported metadata syntax.
- Unknown metadata keys, empty body, unusually long rule body (heuristic threshold 500 lines).
- Approximate rule activation classification: always, file-scoped, description-based, manual.
- Duplicate case-insensitive rule stems, duplicated patterns, ambiguous always/glob combinations, unmatched supported patterns.
- Bounded recursive path scanning and explicit symlink refusal.

A matching glob is a coverage hint, **not evidence that an AI agent activated or obeyed the rule**. An unmatched pattern could intentionally target future files. An always-applied rule legitimately needs no matching-file count.

### Supported metadata subset

```md
---
description: Python conventions for pipelines
globs: "src/**/*.py, tests/**/*.py"
alwaysApply: false
---
Use explicit input validation and deterministic test fixtures.
```

The parser supports single-line plain scalars and single-quoted or JSON-compatible double-quoted strings. `globs` is a scalar with comma-separated patterns. Supported glob operators are `*` and `?` within a path segment, and recursive `**` as a complete segment. Matching is case-sensitive, workspace-relative and uses / separators. A literal comma in a path is not supported. Complex YAML (block scalars, flow sequences, anchors, aliases, inline comments), bracket classes, brace expansion, extglobs and negation are out of scope; use single-line fixtures for reproducible results. Unknown fields are warnings, not a claim that they are invalid in the real product.

The inventory skips common generated and metadata directories including `.git`, `.cursor`, `node_modules`, `.venv`, `venv`, `dist`, and `build`. It skips symlinks and nonregular files, but does not interpret Git ignore patterns. A rule may have at most 128 patterns, and each scan has a 500,000 pattern-to-path comparison budget; reports mark incomplete coverage. Unmatched findings are not emitted when an inventory scan hits its entry budget. Root directory is selected explicitly; no user/home, team, inherited-parent, plugin or account-synced rules are sought. File editing during a scan is not supported.

### Glob examples

These examples apply to this auditor's supported subset, not to every glob engine.
Patterns are checked before matching; unsupported patterns produce an
`UNSUPPORTED_GLOB` finding rather than being evaluated.

| Pattern | Supported? | Example behavior |
| --- | --- | --- |
| `src/*.py` | Yes | Matches `src/a.py`, but not `src/nested/a.py`. |
| `src/**/test?.py` | Yes | Matches `src/test1.py` and `src/unit/test2.py`, but not `src/test10.py`. |
| `**/*.md` | Yes | Matches `README.md` and `docs/guide.md`, but not `README.MD` (case-sensitive). |
| `docs/v1.0+guide.md` | Yes | Matches that exact path, but not `docs/v1X0guide.md`; dots and plus signs are literal. |
| `assets/hello world.txt` | Yes | Matches that space-containing path, but not `assets/hello-world.txt`. |
| `../outside.py` | No | Parent-directory segments are rejected. |
| `src\*.py` | No | Use forward slashes instead of backslashes. |
| `src/[ab].py` | No | Bracket classes are outside the supported subset. |
| `src/**.py` | No | Recursive `**` must occupy an entire path segment. |
| `!src/*.py` | No | Negated patterns are not supported. |

### Format references and status

- [Cursor Rules documentation](https://cursor.com/docs/context/rules) (at the Dec 28, 2026 review, this URL redirected to the current [Grok Build Rules documentation](https://docs.grok.com/build/agents-window/rules), which documents compatibility with `.cursor/rules` and the three metadata fields).
- This tool deliberately checks a documented-compatible subset, not a full product YAML parser or runtime simulator. It has not been tested in the Cursor editor.

Cursor Rule Audit is a community-maintained utility and is not affiliated with or endorsed by Cursor or any AI provider.

## Contribute

Open an issue or PR with a synthetic reproduction, use a local branch and run the unit tests before submitting. See [CONTRIBUTING.md](CONTRIBUTING.md), [ROADMAP.md](ROADMAP.md), and [SECURITY.md](SECURITY.md).

MIT licensed.
