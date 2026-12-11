# AGENTS.md

Instructions for AI coding agents (OpenAI Codex, Cursor, Devin, Claude Code,
Gemini CLI, …) working with this repository. Claude Code also reads
[CLAUDE.md](CLAUDE.md); everything here applies to it too.

This repo has **two audiences**, and this file serves both:

1. **Agents developing TaintScope** (changing the engine, rules, reporters).
2. **Agents using TaintScope** to audit *another* codebase for vulnerabilities.

---

## 1. Using TaintScope to audit code (the automated path)

TaintScope ships an **MCP server** and two **skills** so any MCP-capable agent
can run source-to-sink taint analysis as a first-class tool. Prefer these over
grepping for vulnerabilities by hand.

### MCP tools (server: `taintscope`)
- `taint_scan` — scan files/dirs → CWE-tagged findings. Set `audit: true`
  (and optionally `profile`) to also run the structural analyzers (access
  control / IDOR, CSRF, weak crypto).
- `taint_scan_source` — scan an inline snippet (`lang: php|python`).
- `taint_rules` — the active sources/sinks/sanitizers (the engine's lens).
- `taint_categories` — category → CWE / OWASP / severity / remediation.

Launch command (stdio): `python3 -m taintscope.mcp_server`.
Wiring for each harness is in [docs/AUTOMATION.md](docs/AUTOMATION.md); run
`python3 scripts/install_agents.py --all` to configure them.

### Skills
- `skills/audit-orchestrator` — run a **whole-app audit**: detect framework,
  scan, **fan out one subagent per vulnerability class/module**, persist to
  memory, produce a ranked report. Start here for "audit this app".
- `skills/taint-hunt` — injection classes: scan → verify in source → report.
- `skills/taint-triage` — report / downgrade / drop with a severity rubric.
- `skills/hunt-access-control` — confirm broken-access-control / IDOR / CSRF
  candidates by reasoning about intent and object ownership.
- `skills/hunt-logic` — business logic, mass assignment, race conditions — the
  classes a scanner can only *surface*, not decide.
- `skills/hunt-crypto` — confirm weak-crypto candidates are real security uses.

### Two things that matter most
1. **Confidence is real.** `firm` findings are traced data flows (still verify
   the sanitizer). `needs-review` findings are *candidates* — you must confirm
   them against the code's intent before reporting. See
   [docs/DESIGN.md](docs/DESIGN.md).
2. **Never report a finding you haven't confirmed by reading the cited source.**
   A clean scan means "no candidates in what we modeled" — not "secure". Audit
   only code the user owns or may assess.

---

## 2. Developing TaintScope

```bash
pip install -e ".[dev]"                   # package + dev deps
cd php-ast && composer install && cd ..    # PHP front-end (nikic/PHP-Parser)
pytest -q                                  # all tests (PHP tests skip w/o composer)
taintscope scan ./examples --verbose       # run the tool
```

Architecture, the engine's invariants, and how to add rules/languages/reporters
are documented in **[CLAUDE.md](CLAUDE.md)** — read it before changing the
engine. Key points for any agent:

- The normalized `Node` IR (`taintscope/ast/base.py`) is the contract; the
  engine reads only it.
- Sanitizers clear taint **per category**; soundness over precision (prefer a
  false positive to a missed flow).
- CWE/severity metadata lives in `taintscope/taint/categories.py` — don't
  hard-code it elsewhere.
- Optional layers (DB/API/LLM) must stay optional and import lazily.
- **Every new detection needs a fixture + a test.** Run `pytest -q` before
  finishing; it must be green.
- Don't commit `php-ast/vendor/`, scan targets, or secrets. Branch for changes;
  commit/push only when asked.

> Note: the LLM false-positive classifier is an **optional** layer. The
> automation above (MCP + skills) does not require any LLM API key — agents
> bring their own reasoning; TaintScope provides the analysis.
