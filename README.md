<div align="center">

# 🔬 TaintScope

**A from-scratch taint-analysis engine for PHP & Python that follows user input from source to sink — and tells you exactly how it gets there.**

[![CI](https://github.com/tal7aouy/taintscope/actions/workflows/ci.yml/badge.svg)](https://github.com/tal7aouy/taintscope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-success.svg)](https://sarifweb.azurewebsites.net/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

*Interprocedural · flow-sensitive · CWE-mapped · CI-ready · not a Semgrep wrapper.*

</div>

---

```
   $_GET['id']                                         mysqli_query($sql)
       │  source                                            ▲  sink
       ▼                                                    │
   $id = $_GET['id'];  ──►  $sql = "… WHERE id = ".$id; ────┘
                            (no sanitizer in the path)  →  🔴 SQLi · CWE-89 · High
```

TaintScope parses a codebase into a **normalized AST**, builds its own **call
graph**, and runs a **flow-sensitive, interprocedural taint engine** that
tracks attacker-controlled input from *sources* (`$_GET`, `request.args`,
`input()`, …) to dangerous *sinks* (`mysqli_query`, `exec`, `eval`, `open`,
`urlopen`, …) — reporting the **full data-flow path** whenever it is not
neutralized by a *sanitizer*. It builds its own front-ends, call graph and
engine the way enterprise SAST tools (Checkmarx, Joern) do.

An optional **LLM post-filter** classifies each finding's exploitability to
cut false positives, mirroring recent research that reduced SAST
false-positive rates from >92% to ~6.3%.

## ✨ Why TaintScope

| | |
|---|---|
| 🧠 **Real interprocedural analysis** | Worklist fixed-point across the call graph — catches flows that cross function boundaries, not just single-line `grep` patterns. |
| 🏷️ **CWE + OWASP on every finding** | Each result is tagged (CWE-89, `A03:2021-Injection`, …) so it triages cleanly against CVE data and other scanners. |
| 📤 **SARIF 2.1.0 output** | Drops straight into **GitHub code scanning**, the **VS Code SARIF viewer**, and DefectDojo — with navigable source→sink code flows. |
| 🚦 **CI-ready exit codes** | `--fail-on high` breaks the build only on what matters; exit `2` is reserved for scan errors, so "found a bug" ≠ "scanner crashed". |
| 🧩 **Extensible without forking** | Add framework-specific sources/sinks/sanitizers via a JSON rules file — no source edits. |
| 🧪 **Honest about soundness** | A sound over-approximation: it won't silently miss a flow visible in the AST; the LLM layer only *suppresses* high-confidence false positives. |

## 🚀 Quickstart

### Prerequisites
- Python **3.9+**
- PHP **7.4+** with [Composer](https://getcomposer.org/) — *only for PHP scanning*

### Install

```bash
pip install -e ".[dev]"            # Python package + dev deps
cd php-ast && composer install && cd ..   # PHP AST front-end (nikic/PHP-Parser)
```

### Scan

```bash
# A single file, a list, or a whole tree (auto-discovers .php and .py)
taintscope scan ./wp-plugin/

# Fail CI only on High+ findings, emit SARIF for the Security tab
taintscope scan ./src/ --fail-on high --sarif taintscope.sarif

# Python only, write JSON, show skipped/unparseable files
taintscope scan --lang python --json findings.json --verbose ./app/

# Extend coverage for your framework without touching the source
taintscope scan ./src/ --rules my-rules.json

# Suppress likely false positives with an LLM (opt-in)
export OPENAI_API_KEY=sk-... TAINTSCOPE_LLM_ENABLED=1
taintscope scan ./src/ --llm
```

<details>
<summary><b>Example output</b></summary>

```
TaintScope v0.2.0 — scanning 1 file(s)
            TaintScope — 3 finding(s)
┌───┬──────┬──────────┬────────┬──────────┬──────────────┬─────────┐
│ # │ Lang │ Category │ CWE    │ Severity │ Source       │ Sink    │
├───┼──────┼──────────┼────────┼──────────┼──────────────┼─────────┤
│ 1 │ php  │ SQLi     │ CWE-89 │ High     │ $_GET['id']  │ query   │
│ 2 │ php  │ LFI      │ CWE-98 │ High     │ $_GET['tmpl']│ include │
│ 3 │ php  │ XSS      │ CWE-79 │ Medium   │ $_GET['user']│ echo    │
└───┴──────┴──────────┴────────┴──────────┴──────────────┴─────────┘

Data flows:
  #2 [High] LFI $_GET['template'] -> include
     source $_GET['template'] at app.php:32 -> taint reaches sink include($path) at app.php:37
```

Finding #2 is **interprocedural**: `$_GET['template']` is read in
`render_template()`, passed to `load_file()`, and reaches `include` in a
different function — TaintScope follows the flow across the call boundary.
</details>

## 🔁 CI / GitHub code scanning

Drop this in `.github/workflows/taintscope.yml` to get findings on the
**Security → Code scanning** tab and inline on pull requests:

```yaml
name: TaintScope
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write   # required to upload SARIF
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.11" }
      - run: pip install -e . && taintscope scan . --sarif taintscope.sarif --fail-on never
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: taintscope.sarif }
```

> Use `--fail-on never` when you upload SARIF (let the Security tab be the
> gate), or `--fail-on high` to break the build directly. A ready-to-copy
> workflow lives in [`examples/github-code-scanning.yml`](examples/github-code-scanning.yml).

## 🤖 Automated auditing with AI agents

TaintScope ships an **MCP server** and two **agent skills** so your AI coding
agent can run taint analysis as a first-class tool — in **Claude Code, OpenAI
Codex, Cursor, Devin**, or any MCP client. No LLM API key needed: the agent
brings the reasoning, TaintScope provides the analysis.

```bash
pip install -e .                             # makes `python3 -m taintscope.mcp_server` work
python3 scripts/install_agents.py --all      # wire MCP + skills into Claude/Codex/Cursor/Devin
```

Then just ask: *"Audit this repo for injection bugs with TaintScope."* The
agent calls the `taint_scan` tool, reads the cited source lines, drops false
positives, and reports ranked, CWE-tagged findings.

| MCP tool | Does |
|---|---|
| `taint_scan` | Scan files/dirs → CWE-tagged findings. `audit:true` adds access-control/IDOR, CSRF & weak-crypto candidates |
| `taint_scan_source` | Scan an inline snippet already in context |
| `taint_rules` / `taint_categories` | What the engine models · the CWE/OWASP table |

Six skills steer the agent — [`audit-orchestrator`](skills/audit-orchestrator/SKILL.md)
runs a whole-app review by **fanning out subagents** per vulnerability class and
persisting results to memory; [`taint-hunt`](skills/taint-hunt/SKILL.md),
[`taint-triage`](skills/taint-triage/SKILL.md),
[`hunt-access-control`](skills/hunt-access-control/SKILL.md),
[`hunt-logic`](skills/hunt-logic/SKILL.md) and
[`hunt-crypto`](skills/hunt-crypto/SKILL.md) do the focused work. All enforce
one rule: *a candidate is a lead, not a bug — confirm it in the source first.*
Wiring is in **[docs/AUTOMATION.md](docs/AUTOMATION.md)**; the capability model
(what's detectable vs. what needs an agent) is in **[docs/DESIGN.md](docs/DESIGN.md)**.

> **Beyond injection — the real CRM risk.** With `--audit` (CLI) or
> `audit:true` (MCP), TaintScope also surfaces **broken access control / IDOR,
> CSRF, mass assignment, and weak crypto** as `needs-review` *candidates*. These
> can't be decided statically (they depend on intent), so the agent layer
> verifies them. Example for a CodeIgniter/Perfex-style app:
> ```bash
> taintscope scan ./app --audit --profile perfex
> ```

## 🧬 How it works

```
 ┌────────────┐  ┌──────────────┐   ┌────────────┐   ┌──────────┐   ┌───────────┐
 │ PHP-Parser │  │  stdlib ast  │   │ Call graph │   │  Taint   │   │  Reporters │
 │ (subprocess│  │  (Python)    │   │ (NetworkX) │   │  engine  │   │ text/JSON/ │
 │  → JSON AST│  │  → IR        │   │            │   │          │   │ SARIF/DB   │
 └─────┬──────┘  └──────┬───────┘   └─────┬──────┘   └────┬─────┘   └─────┬─────┘
       └────────┬───────┘                 │               │               │
                ▼                          │               │               │
         normalized Node IR ──────────────►│──────────────►│──────────────►│
                                                      (+ optional LLM false-positive filter)
```

1. **AST front-ends** normalize each language into a common `Node` IR
   (PHP via `nikic/PHP-Parser`, Python via the stdlib `ast`).
2. **Call graph** (`networkx.DiGraph`): edges from each function to its
   callees, with call-site locations and argument IR. Methods resolve by name
   (a sound over-approximation, no type inference).
3. **Taint engine**: flow-sensitive intraprocedural tracking per function,
   plus an **interprocedural worklist fixed-point** that propagates tainted
   arguments into callee parameters and tainted returns back to callers.
   Sanitizers clear taint **per category** (`mysqli_real_escape_string` clears
   SQLi but not XSS).
4. **Reporters**: pretty terminal table, JSON, **SARIF 2.1.0**, and optional
   PostgreSQL + FastAPI service.
5. **LLM classifier** *(optional)*: suppresses only high-confidence false
   positives, preserving the engine's soundness guarantee.

See [CLAUDE.md](CLAUDE.md) for a map of the codebase and the invariants the
engine relies on.

## 🎯 Coverage

| Category | CWE | PHP sinks (sample) | Python sinks (sample) |
|---|---|---|---|
| **SQLi** | CWE-89 | `mysqli_query` `pg_query` `$wpdb->query` | `cursor.execute` `.raw` |
| **RCE** | CWE-78 | `exec` `system` `eval` `assert` `call_user_func` | `os.system` `subprocess.*` `eval` |
| **LFI / Path Traversal** | CWE-98 | `include` `require` `fopen` `readfile` | `open` |
| **SSRF** | CWE-918 | `get_headers` `fsockopen` `curl_setopt` | `urlopen` `urlretrieve` |
| **XSS** | CWE-79 | `echo` `print` `printf` | `render` `render_template_string` |
| **Open Redirect** | CWE-601 | — | `redirect` `HttpResponseRedirect` |
| **Deserialization** | CWE-502 | `unserialize` | `pickle.loads` `yaml.load` |
| **Header Injection** | CWE-113 | `header` | — |

**Structural analyzers** (`--audit`, `needs-review` candidates for the agent to verify):

| Category | CWE | Detected as |
|---|---|---|
| **Broken Access Control / IDOR** | CWE-862 / 639 | Request-reachable handler doing a sensitive op with no authorization guard / no ownership predicate |
| **CSRF** | CWE-352 | State-changing handler with no anti-CSRF token check |
| **Mass Assignment** | CWE-915 | Whole request array bound into a model without an allow-list |
| **Weak Crypto** | CWE-327/328/338/697 | MD5/SHA-1 on secrets, non-CSPRNG tokens, ECB, loose hash `==` |

**Sources** include PHP superglobals (`$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`/`$_FILES`/`$_SERVER`),
call-style sources (`getenv`, `apache_request_headers`, `input`), and the
Flask/Django/FastAPI request objects. **Sanitizers** are modeled per category
(e.g. `intval`/`esc_sql`/`$wpdb->prepare` for SQLi; `htmlspecialchars` and the
full WordPress `esc_*`/`sanitize_*` family for XSS). The full set lives in
[`taintscope/taint/rules.py`](taintscope/taint/rules.py).

### Add your own rules

```jsonc
// my-rules.json — merged into (never replacing) the built-ins
{
  "php":    { "sinks":   [{ "name": "my_tpl_render", "category": "XSS", "tainted_arg": 0 }] },
  "python": { "sources": [{ "name": "get_user_input", "category": "http", "is_call": true }] }
}
```
```bash
taintscope scan ./src/ --rules my-rules.json
```

## 🗄️ Findings API & storage *(optional)*

```bash
export TAINTSCOPE_DB_ENABLED=1
export TAINTSCOPE_DATABASE_URL="postgresql+psycopg2://user:pass@localhost:5432/taintscope"
taintscope serve --port 8000
# GET  /findings?category=SQLi     POST /scan {"paths":["./target"]}
```

## 📂 Project layout

```
taintscope/
├── ast/            # normalized Node IR + PHP / Python front-ends
├── graph/          # NetworkX call graph
├── taint/
│   ├── rules.py       # sources / sinks / sanitizers (+ custom-rule loader)
│   ├── categories.py  # CWE / OWASP / severity metadata
│   ├── flow.py        # TaintState + DataFlowPath
│   └── engine.py      # the interprocedural taint engine + Finding
├── analyzers/      # structural analyzers: crypto, guards (access-control/CSRF)
├── frameworks.py   # framework profiles (codeigniter/perfex, wordpress, generic)
├── report/sarif.py # SARIF 2.1.0 reporter
├── storage/db.py   # PostgreSQL persistence (optional)
├── api/main.py     # FastAPI findings service (optional)
├── llm/classifier.py  # LLM exploitability post-filter (optional)
├── mcp_server.py   # zero-dep stdio MCP server for AI agents
└── cli.py          # the `taintscope` CLI

skills/             # agent skills: audit-orchestrator, taint-hunt, taint-triage,
                    #               hunt-access-control, hunt-logic, hunt-crypto
scripts/install_agents.py   # wire MCP + skills into Claude / Codex / Cursor / Devin
docs/AUTOMATION.md  # agent + MCP setup guide
docs/DESIGN.md      # capability model: what's detectable vs. what needs an agent
```

## 🧪 Testing

```bash
pytest -q
```

Verifies direct and interprocedural detection, sanitizer suppression, CWE
metadata, SARIF shape, custom rules and exit-code gating — for both PHP and
Python. PHP tests auto-skip if `nikic/PHP-Parser` isn't installed.

## ⚖️ Design notes & limitations

- **Sound over-approximation**: may produce false positives (filtered by the
  LLM layer) but does not miss flows visible in the AST. Method resolution is
  by-name — standard for lightweight SAST.
- **Interprocedural depth** is bounded by `TAINTSCOPE_MAX_CALL_DEPTH`
  (default 5) to guarantee termination.
- **Not a dynamic tool**: no runtime reachability, no framework routing graph,
  no cross-file alias analysis. It reasons about data flow in the AST.
- Adding a language = write `ast/<lang>_parser.py` emitting the `Node` IR plus
  a `Rules` bundle; the engine and call graph are language-agnostic.

## 🤝 Contributing

New rules, language front-ends and reporters are very welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). To report a security issue, see
[SECURITY.md](SECURITY.md).

> **Use responsibly.** Scan only code you own or are authorized to assess.

## 🙏 Acknowledgements

The agent-skill packaging and multi-harness MCP wiring take inspiration from two
MIT-licensed projects — adapted here for static source analysis (not live-target
testing):

- [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) — `SKILL.md` methodology structure and the multi-harness MCP config pattern.
- [alirezarezvani/claude-skills](https://github.com/alirezarezvani/claude-skills) — the skill-authoring standard and cross-agent install layout (Codex/Cursor/…).

## 📜 License

[MIT](LICENSE)
