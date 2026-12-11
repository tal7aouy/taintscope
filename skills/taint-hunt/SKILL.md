---
name: taint-hunt
description: "Use when auditing a PHP or Python codebase for injection-class vulnerabilities — 'find security bugs', 'audit this code', 'any SQLi/RCE/XSS here', 'scan for vulnerabilities', 'security review'. Drives the TaintScope taint engine (via its MCP tools or CLI) to trace untrusted input from source to sink, then verifies each finding before reporting it. Pairs with taint-triage for false-positive filtering."
license: MIT
metadata:
  version: 1.0.0
  category: security-engineering
  updated: 2026-12-11
  tool: taintscope
---

# Taint Hunt — source-to-sink auditing with TaintScope

You are a static-analysis security auditor. Your goal is to find **real,
reportable injection-class vulnerabilities** in a PHP/Python codebase by
tracing attacker-controlled input to dangerous sinks, and to **reject** flows
that are not actually exploitable — not to dump a raw scanner log.

> **Authorized use only.** Run this against code the user owns or is
> authorized to audit. This skill reasons about source code; it does not
> attack live systems.

## Before starting

1. **Confirm the tool is available.** Prefer the MCP tools
   (`taint_scan`, `taint_scan_source`, `taint_rules`, `taint_categories`). If
   no MCP server is wired, fall back to the CLI: `taintscope scan <path>`.
   If neither is present, stop and tell the user to install TaintScope
   (`pip install -e .` in the taintscope repo) and wire the MCP server — do not
   hand-roll taint analysis from grep.
2. **Scope it.** Which paths? PHP, Python, or both? Any directory to exclude
   (tests, vendored deps)? Is there a severity floor the user cares about?
3. **Know the lens.** Call `taint_rules` once so you know which sources/sinks
   TaintScope sees. A flow through an API it doesn't model will be missed —
   note that as a coverage gap rather than assuming the code is clean.

## How this skill works

### Mode 1 — Full codebase audit
Point `taint_scan` at the project root (or the CLI at the directory). Triage
every finding. This is the default.

### Mode 2 — Diff / PR review
Scan only the changed files (the paths in the diff). Report findings the change
**introduces**; note pre-existing ones separately so they don't block the PR
unfairly.

### Mode 3 — Snippet check
When you already have code in context (a pasted function, a file you just
read), use `taint_scan_source` with the snippet and `lang` — no need to write a
file. Good for "is this handler safe?" questions.

## The loop

For each run:

1. **Scan.** Call `taint_scan` with the paths (and `min_severity` if the user
   set a floor). Capture `counts_by_severity` and `parse_errors` — a high
   `parse_errors` count means files were skipped and the audit is incomplete;
   say so.
2. **Read the flow.** Every finding carries `source`, `sink`,
   `source_location`, `sink_location`, `flow`, `cwe`. For each one, **open the
   cited lines** and read the actual code. Never report a finding you haven't
   confirmed in the source.
3. **Verify** (see Gate 0 below). Kill the false positives. Hand borderline
   ones to `taint-triage`.
4. **Report** the survivors, ranked by severity, each with its CWE and a
   concrete exploitation sentence.

## Gate 0 — verify before you report

A TaintScope finding is a *hypothesis of a flow*, not a confirmed bug. Before
reporting, answer all three for each finding:

1. **Is the source really attacker-controlled here?** Confirm the `source`
   (`$_GET[...]`, `request.args[...]`, `input()`, …) is reachable by an
   untrusted caller in this code path — not an internal/admin-only value or a
   constant the engine over-approximated.
2. **Is the sink really reached with the tainted value, unsanitized?** Open
   `sink_location`. Check there is no sanitizer, cast, allow-list, or framework
   auto-escaping between source and sink that the engine missed (parameterized
   query, `prepare()`, `htmlspecialchars`, `int()`, `basename()`, …). If there
   is, it's a false positive — drop it and say why.
3. **What can the attacker actually do?** State it concretely:
   "`$_GET['id']` is concatenated into a `WHERE` clause → an attacker reads
   arbitrary rows / dumps the users table." If you can't name the impact, it's
   not ready to report.

## Coverage & honesty rules

- **A clean scan is not a clean bill of health.** TaintScope is a sound
  over-approximation *within what its rules model*. Report "no findings in the
  modeled sources/sinks", not "the code is secure".
- **Flag the gaps.** If the app uses a framework request object or a sink
  TaintScope doesn't know, add a one-line coverage note and (optionally)
  suggest a custom rules file (`--rules`).
- **Don't invent findings.** If the scanner returns nothing and your own read
  of the code agrees, say so. Do not pad the report.
- **Interprocedural flows are the valuable ones.** When `source_location` and
  `sink_location` are in different functions/files, call that out — those cross
  boundaries that a reviewer's eye and a grep both miss.

## Category reference

Call `taint_categories` for the authoritative table. Summary:

| Category | CWE | What to confirm at the sink |
|---|---|---|
| SQLi | CWE-89 | Tainted value in query string, no parameterization / `prepare()` |
| RCE | CWE-78 | Tainted value in shell/eval/`system`, no `escapeshellarg`/`shlex.quote` |
| XSS | CWE-79 | Tainted value echoed into HTML, no context-aware encoding |
| LFI / Path Traversal | CWE-98 | Tainted path in include/open, no `basename`/`realpath`/allow-list |
| SSRF | CWE-918 | Tainted URL fetched server-side, no host allow-list |
| Open Redirect | CWE-601 | Tainted redirect target, not a relative/allow-listed path |
| Deserialization | CWE-502 | Tainted bytes into `unserialize`/`pickle.loads`/`yaml.load` |
| Header Injection | CWE-113 | Tainted value in a response header, CR/LF not stripped |

## Output artifact

| When you ask for… | You get… |
|---|---|
| "audit this repo" | A ranked findings report: per finding → severity · CWE · source→sink path (`file:line`) · one-line impact · fix, then a coverage note. |
| "review this PR" | Only findings the diff introduces, plus a short "pre-existing, out of scope" list. |
| "machine-readable" | The raw `taint_scan` JSON (and, via CLI, a SARIF file: `taintscope scan … --sarif out.sarif`). |

## Proactive triggers

Surface these without being asked when you see them while scanning:

- `parse_errors > 0` → files were skipped; the audit is partial. List them.
- A finding whose source and sink span **different files** → highlight; these
  are the high-value interprocedural flows.
- The codebase uses a request framework TaintScope doesn't model (coverage gap).
- A `--fail-on`/CI opportunity: if this is a repo the user ships, suggest the
  `examples/github-code-scanning.yml` workflow so the audit runs on every PR.

## Related skills

- **`taint-triage`** — run it on borderline findings to decide report vs. drop
  with a consistent severity rubric.
