# CLAUDE.md

Guidance for Claude Code (and other coding agents) working in this repository.
Read this before making changes — it captures the architecture and the
invariants the engine depends on, so edits don't silently break detection.

## What this is

TaintScope is a **from-scratch static taint-analysis engine** for PHP and
Python. It tracks attacker-controlled input from *sources* to dangerous
*sinks* across function boundaries and reports the data-flow path, unless a
*sanitizer* neutralizes it. It is **not** a wrapper around Semgrep/CodeQL — it
has its own AST front-ends, call graph, and flow engine. Keep it that way.

## Commands

```bash
pip install -e ".[dev]"                 # install package + dev deps
cd php-ast && composer install && cd .. # PHP front-end (nikic/PHP-Parser)

pytest -q                               # run all tests
pytest -q tests/test_engine.py          # core detection only
pytest -q -k sarif                       # a focused subset

taintscope scan ./path --verbose        # run the tool
taintscope dump-ast ./file.php           # inspect the normalized IR (debugging)
```

- PHP tests **auto-skip** when `php-ast/vendor/` is absent — if you change PHP
  behavior, run `composer install` first so they actually execute.
- There is no network/DB/LLM dependency in the default test path; DB, API and
  LLM layers are optional and gated by env vars.

## Architecture (data flow through the pipeline)

```
source files
  → ast/{php_parser,py_parser}.py   normalize to the shared Node IR (ast/base.py)
  → ast/*.extract_functions()       collect FunctionDef list (+ a __global__ pseudo-fn)
  → graph/call_graph.py             build NetworkX DiGraph, resolve callees by name
  → taint/engine.py                 worklist fixed-point over the call graph
      · intraprocedural: env {var: TaintState}, flow-sensitive
      · interprocedural: propagate tainted args → params, tainted returns → callers
  → Finding (taint/engine.py)       enriched with CWE/OWASP from taint/categories.py
  → reporters: cli table · JSON (Finding.to_dict) · report/sarif.py · storage/db.py
  → llm/classifier.py (optional)    suppress high-confidence false positives only
```

### Key files

| File | Responsibility |
|---|---|
| `ast/base.py` | `Node` IR, `FunctionDef`, `Location`. The whole engine depends only on this. |
| `ast/php_parser.py` / `ast/py_parser.py` | Language front-ends → `Node` IR. `_KIND_MAP` maps PHP-Parser node types to stable kinds. |
| `graph/call_graph.py` | Call-graph construction; `_resolve()` maps a name → candidate function keys. |
| `taint/engine.py` | The engine. `_eval_taint` (expression taint), `_eval_call` (source/sanitizer/sink/interproc), `_report` (emit `Finding`). |
| `taint/flow.py` | `TaintState` (immutable; `sanitized_for` set) and `DataFlowPath`. |
| `taint/rules.py` | Sources/sinks/sanitizers per language + JSON custom-rule loader. |
| `taint/categories.py` | Category → CWE/OWASP/severity/remediation. Single source of truth for metadata. |
| `report/sarif.py` | SARIF 2.1.0 output. |
| `analyzers/` | Structural analyzers (`crypto.py`, `guards.py`) run after taint when `--audit`; emit `confidence="needs-review"` candidates. See `docs/DESIGN.md`. |
| `frameworks.py` | `FrameworkProfile`s (codeigniter/perfex, wordpress, generic) that give the structural analyzers framework knowledge. |
| `mcp_server.py` | Zero-dep stdio MCP server (`taint_scan` [+`audit`], `taint_scan_source`, `taint_rules`, `taint_categories`) for AI agents. |
| `cli.py` | `scan` / `serve` / `dump-ast`; output formats and `--fail-on` exit codes. |

**Agent automation** (see [AGENTS.md](AGENTS.md) and [docs/AUTOMATION.md](docs/AUTOMATION.md)):
`skills/taint-hunt` and `skills/taint-triage` are the agent skills; the MCP
server reuses `cli._collect_files` / `cli._build_engine`, so keep those stable.
`scripts/install_agents.py` wires MCP + skills into Claude/Codex/Cursor/Devin.

## Invariants — do not break these

1. **The IR is the contract.** The engine reads only `Node.kind`, `Node.attrs`,
   `Node.children`, `Node.location`. When adding a language or node type, emit
   the existing stable kinds (`Assign`, `FuncCall`, `MethodCall`, `Variable`,
   `ArrayDimFetch`, `Return`, `Echo`, `Include`, `If`, `While`, `For`,
   `Foreach`, `BinaryOp`, …) rather than inventing new ones the engine won't
   branch on.
2. **PHP variable names carry a leading `$`** in the engine's `env` and in
   `TaintState.var` (see `_var_name_of`); Python names do not. Honor the
   `prefix` convention in `_analyze_function` when seeding parameters.
3. **Sanitizers are per-category.** Clearing taint must go through
   `TaintState.sanitize(category)`, which adds to `sanitized_for`; never drop
   taint globally for a category-specific sanitizer. `is_tainted_for(category)`
   is the only reachability check a sink should use.
4. **Soundness over precision.** Prefer a false positive to a missed flow.
   Unknown calls propagate the join of their argument taint to the result.
   Only the LLM layer may *suppress* findings, and only
   `likely-false-positive` above the confidence threshold.
5. **Termination.** Interprocedural recursion is bounded by `max_call_depth`
   and the worklist is capped; keep any new propagation monotonic (use
   `_join_state`) so the fixed-point still converges.
6. **Metadata lives in `categories.py`.** Don't hard-code CWE/severity in the
   engine or reporters — add a category there and reference `info_for()`.
7. **Optional layers stay optional.** DB/API/LLM must never be required for a
   scan. Guard them behind their env flags and import them lazily (as `cli.py`
   does), so a default `pip install` + `taintscope scan` works offline.

## How to extend

- **New sink/source/sanitizer**: add an entry in `taint/rules.py`. A sink needs
  `name`, `category` (must exist in `categories.py`), and `tainted_arg`
  (`-1` = any argument). A *call-style* source (its return value is tainted,
  e.g. `input()`) needs `is_call=True`.
- **New vulnerability category**: add it to `CATEGORIES` in `categories.py`
  (with CWE + OWASP + severity), then reference it from rules. SARIF and all
  reporters pick it up automatically.
- **New language**: add `ast/<lang>_parser.py` with `parse_file` and
  `extract_functions`, emitting the `Node` IR, plus a `default_<lang>_rules()`
  bundle. Wire it into `engine.analyze_paths` and `cli._collect_files`.
- **Always add a fixture + test.** Vulnerable sample under
  `tests/fixtures/<lang>/`, assertion in `tests/`. Tests are the proof the
  symbolic engine works — treat a new detection without a test as unfinished.

## Conventions

- Python **3.9+**; `from __future__ import annotations` at the top of modules.
- Dataclasses for data; type hints throughout; module/function docstrings
  explain the *why*, matching the existing house style.
- No new runtime dependency without a strong reason — custom rules use stdlib
  `json`, not YAML, specifically to avoid one.
- Don't commit `php-ast/vendor/`, scan targets, or secrets (see `.gitignore`).
- Branch for changes; commit/push only when the user asks.
