# Automated auditing with AI agents

TaintScope ships an **MCP server** and two **agent skills** so your AI coding
agent can run source-to-sink taint analysis on demand — in Claude Code, OpenAI
Codex, Cursor, Devin, or any MCP-capable tool. No LLM API key is required: the
agent brings the reasoning, TaintScope provides the analysis.

```
        your agent (Claude / Codex / Cursor / Devin)
                 │  calls MCP tool
                 ▼
   python3 -m taintscope.mcp_server        ← stdio MCP server (zero extra deps)
                 │
      taint_scan · taint_scan_source · taint_rules · taint_categories
                 ▼
          TaintScope engine → CWE-tagged source→sink findings (JSON)
```

The agent is guided by two skills to use the tools *well* — scan, then **verify
each finding in the source** before reporting it:

- [`skills/taint-hunt`](../skills/taint-hunt/SKILL.md) — audit a codebase.
- [`skills/taint-triage`](../skills/taint-triage/SKILL.md) — report / downgrade / drop findings.

## 1. Install TaintScope (once)

```bash
pip install -e .                           # makes `python3 -m taintscope.mcp_server` work
cd php-ast && composer install && cd ..     # only if you scan PHP
```

## 2. Wire it into your agents (one command)

```bash
python3 scripts/install_agents.py --all          # Claude, Codex, Cursor, Devin
# or pick: --claude --codex --cursor --devin   ·   preview with --dry-run
```

The installer is idempotent and backs up every file it changes. What it does
per harness:

| Agent | MCP config written | Skills copied to | Rules/instructions |
|---|---|---|---|
| **Claude Code** | `~/.claude.json` → `mcpServers.taintscope` | `~/.claude/skills/` | `CLAUDE.md` + project `.mcp.json` |
| **OpenAI Codex** | `~/.codex/config.toml` → `[mcp_servers.taintscope]` | `~/.codex/skills/` | `AGENTS.md` + `.codex/skills-index.json` |
| **Cursor** | `~/.cursor/mcp.json` → `mcpServers.taintscope` | *(uses rules)* | `.cursor/rules/taintscope.mdc` |
| **Devin** | printed instructions (added in Devin's web UI) | *(uses MCP)* | `AGENTS.md` |

Restart the agent afterward so it picks up the new server.

## 3. Use it

Ask your agent, in any project:

> "Audit this repo for injection bugs with TaintScope."
> "Is this request handler vulnerable to SQLi?"
> "Review the files in this PR for taint flows."

The agent calls `taint_scan`, reads the cited source lines, drops false
positives, and reports ranked, CWE-tagged findings.

---

## Per-harness details

### Claude Code
- **Project-scoped (committed):** this repo's [`.mcp.json`](../.mcp.json) is
  picked up automatically when you open the repo — approve it when prompted.
- **User-scoped (any project):** the installer adds the server to
  `~/.claude.json`, or do it yourself:
  ```bash
  claude mcp add taintscope -- python3 -m taintscope.mcp_server
  ```
- Skills in `~/.claude/skills/` are available everywhere; the project
  `CLAUDE.md`/`AGENTS.md` point Claude at them.

### OpenAI Codex
- MCP servers live in `~/.codex/config.toml`. The installer appends:
  ```toml
  [mcp_servers.taintscope]
  command = "python3"
  args = ["-m", "taintscope.mcp_server"]
  ```
  (reference copy: [`.codex/config.toml`](../.codex/config.toml)).
- Skills install to `~/.codex/skills/`; the index is
  [`.codex/skills-index.json`](../.codex/skills-index.json).
- Codex reads [`AGENTS.md`](../AGENTS.md) for repo-level instructions.

### Cursor
- Global MCP: `~/.cursor/mcp.json`. Project MCP ships in
  [`.cursor/mcp.json`](../.cursor/mcp.json).
- The rule [`.cursor/rules/taintscope.mdc`](../.cursor/rules/taintscope.mdc)
  tells Cursor to reach for the TaintScope tools on `*.php`/`*.py` security
  questions.

### Devin
- Add the MCP server in **Devin → Settings → MCP** as a stdio server:
  - command `python3`, args `-m taintscope.mcp_server`.
- Put `pip install -e .` (and `composer install` for PHP) in Devin's setup so
  the server is importable in its environment.
- Devin reads [`AGENTS.md`](../AGENTS.md) from the repo for how to use the tools.

### Any other MCP client (Gemini CLI, Windsurf, OpenCode, …)
Register a stdio server named `taintscope` with command
`python3 -m taintscope.mcp_server`. The four tools (`taint_scan`,
`taint_scan_source`, `taint_rules`, `taint_categories`) work identically.

## MCP tool reference

| Tool | Arguments | Returns |
|---|---|---|
| `taint_scan` | `paths[]`, `lang?`, `min_severity?`, `rules_file?` | `{summary, counts_by_severity, scanned_files, parse_errors, findings[]}` |
| `taint_scan_source` | `code`, `lang` (`php`/`python`), `min_severity?` | same shape, one virtual file |
| `taint_rules` | — | active sources / sinks / sanitizers per language |
| `taint_categories` | — | category → CWE / OWASP / severity / remediation |

Each finding includes `category`, `cwe`, `owasp`, `severity`, `source`, `sink`,
`source_location`, `sink_location`, `flow`, `message`, and `remediation`.

## Verify the server by hand

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | python3 -m taintscope.mcp_server
```

You should get an `initialize` result and the list of four tools.

## CI (no agent required)

For a non-interactive gate, skip the agent and run the CLI straight in CI —
see [`examples/github-code-scanning.yml`](../examples/github-code-scanning.yml)
(SARIF upload to the GitHub Security tab) and the CI section of the
[README](../README.md).
