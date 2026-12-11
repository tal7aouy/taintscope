# Changelog

All notable changes to TaintScope are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added — beyond injection: structural analyzers + agent reasoning
- **Two-layer detection** (see `docs/DESIGN.md`): deterministic finders surface
  candidates; the agent layer verifies them against intent. Findings now carry
  `confidence` (`firm` vs `needs-review`) and `detector` fields.
- **Structural analyzers** (`taintscope/analyzers/`, CLI `--audit`, MCP
  `audit:true`): weak/misused **crypto** (CWE-327/328/338/697, fairly precise),
  and **broken access control / IDOR** + **CSRF** candidates (CWE-862/639/352)
  via a framework-aware missing-guard analysis.
- **Framework profiles** (`taintscope/frameworks.py`, `--profile`): `generic`,
  `codeigniter`/`perfex` (Perfex CRM), `wordpress`, with auto-detection.
- New categories: BrokenAccessControl, CSRF, MassAssignment, WeakCrypto, SSTI.
- **Agent skills**: `audit-orchestrator` (whole-app audit that fans out
  subagents and uses memory), `hunt-access-control`, `hunt-logic` (business
  logic / mass assignment / race conditions), `hunt-crypto`.

### Added — AI-agent automation
- **MCP server** (`taintscope/mcp_server.py`, `python3 -m taintscope.mcp_server`
  or the `taintscope-mcp` entry point): a zero-dependency stdio Model Context
  Protocol server exposing `taint_scan`, `taint_scan_source`, `taint_rules`,
  and `taint_categories`. Works with any MCP client; no LLM API key required.
- **Agent skills** `skills/taint-hunt` and `skills/taint-triage` — scan →
  verify-in-source (Gate 0) → report, and a report/downgrade/drop triage rubric.
- **Multi-harness wiring**: `scripts/install_agents.py` (idempotent, backs up)
  configures the MCP server + skills for **Claude Code, OpenAI Codex, Cursor,
  and Devin**. Ships `AGENTS.md`, project `.mcp.json`, `.cursor/` (mcp.json +
  rule), and `.codex/` (config.toml + skills-index.json).
- `docs/AUTOMATION.md` — end-to-end agent/MCP setup guide.

## [0.2.0] - 2026-12-11

### Added
- **CWE + OWASP metadata** on every finding via a new
  `taint/categories.py` single-source-of-truth table (CWE, OWASP 2021,
  severity, remediation). Findings now expose `cwe`, `owasp`, `title`,
  `message`, and `remediation`.
- **SARIF 2.1.0 reporter** (`report/sarif.py`, `taintscope scan --sarif`) with
  per-category rules, CWE tags, `security-severity`, and navigable
  source→sink `codeFlows` — ready for GitHub code scanning and the VS Code
  SARIF viewer.
- **CI-friendly exit codes**: `--fail-on {critical,high,medium,low,any,never}`
  and `--min-severity`. Exit `2` is now reserved for scan/usage errors
  (distinct from "findings present").
- **Custom rules**: `taintscope scan --rules file.json` merges user-defined
  sources/sinks/sanitizers into the built-ins (stdlib JSON, no new deps).
- **Call-style sources**: `input()`, `getenv()`, `apache_request_headers()`
  are now detected (their return value is tainted).
- **New categories & coverage**: SSRF (CWE-918) and Open Redirect (CWE-601);
  additional PHP sinks (`pg_query`, `assert`, `create_function`,
  `call_user_func`, `get_headers`, `fsockopen`, `curl_setopt`, `$wpdb`
  getters) and Python sinks (`urlopen`, `render_template_string`, `redirect`,
  `executescript`).
- Repository hygiene: `LICENSE`, `CLAUDE.md`, `CONTRIBUTING.md`, `SECURITY.md`,
  GitHub Actions CI, and a copy-paste code-scanning workflow + example rules.

### Changed
- Terminal output now shows a **CWE column** and color-coded severities.
- PostgreSQL schema stores `cwe` and `owasp`.

## [0.1.0]

### Added
- Initial engine: PHP (`nikic/PHP-Parser`) and Python (stdlib `ast`)
  front-ends, NetworkX call graph, flow-sensitive interprocedural taint
  engine, per-category sanitizers, optional LLM false-positive filter,
  PostgreSQL storage, and a FastAPI findings service.
