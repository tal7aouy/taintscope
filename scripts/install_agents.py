#!/usr/bin/env python3
"""install_agents.py — wire the TaintScope MCP server + skills into AI agents.

One command configures the TaintScope MCP server (and copies the skills, where
the harness has a skills folder) for the agents you name. Idempotent, backs up
every file it touches, and has a ``--dry-run``.

    python3 scripts/install_agents.py --all
    python3 scripts/install_agents.py --claude --codex --cursor
    python3 scripts/install_agents.py --codex --dry-run

Harness config targets (verified against each tool's docs):
  - Claude Code  ~/.claude.json            mcpServers.taintscope  (JSON, merged)
                 ~/.claude/skills/          skills copied here
  - OpenAI Codex ~/.codex/config.toml       [mcp_servers.taintscope]  (TOML, appended)
                 ~/.codex/skills/           skills copied here
  - Cursor       ~/.cursor/mcp.json         mcpServers.taintscope  (JSON, merged)
                 (per-project rules ship in .cursor/rules/ — not global)
  - Devin        no local file — MCP is added in Devin's web settings; this
                 prints the exact stdio command + a pointer to AGENTS.md.

This writes config only; it never installs TaintScope itself. Install that
first:  pip install -e .  (in this repo).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS_DIR = os.path.join(REPO, "skills")
SKILLS = ["audit-orchestrator", "taint-hunt", "taint-triage",
          "hunt-access-control", "hunt-logic", "hunt-crypto"]

# Launch TaintScope's stdio MCP server with the same interpreter running this.
MCP_COMMAND = sys.executable or "python3"
MCP_ARGS = ["-m", "taintscope.mcp_server"]


def _p(path: str) -> str:
    return os.path.expanduser(path)


def backup(path: str, dry: bool) -> None:
    if os.path.exists(path):
        b = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
        if not dry:
            shutil.copy2(path, b)
        print(f"    ↺ backed up {path} -> {b}")


def copy_skills(dest_root: str, dry: bool) -> None:
    for name in SKILLS:
        src = os.path.join(SKILLS_DIR, name)
        dst = os.path.join(dest_root, name)
        if not os.path.isdir(src):
            continue
        print(f"    · skill {name} -> {dst}")
        if dry:
            continue
        os.makedirs(dst, exist_ok=True)
        shutil.copy2(os.path.join(src, "SKILL.md"), os.path.join(dst, "SKILL.md"))


def _read_json(path: str) -> dict:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError) as exc:
        print(f"  ! cannot parse {path} ({exc}); leaving it untouched.")
        return None  # signal failure


def _write_json(path: str, data: dict, dry: bool) -> None:
    if dry:
        print(f"      [dry-run] would write {path}")
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    backup(path, dry)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")


def _mcp_entry(include_type: bool) -> dict:
    entry = {"command": MCP_COMMAND, "args": list(MCP_ARGS)}
    if include_type:
        entry = {"type": "stdio", **entry}
    return entry


def _write_json_mcp(path: str, harness: str, include_type: bool, dry: bool) -> bool:
    cfg = _read_json(path)
    if cfg is None:
        print(f"  x {harness}: skipped (unparseable config).")
        return False
    servers = cfg.setdefault("mcpServers", {})
    entry = _mcp_entry(include_type)
    if servers.get("taintscope") == entry:
        print(f"  = {harness}: MCP already configured ({path}).")
        return True
    servers["taintscope"] = entry
    print(f"  -> {harness}: set mcpServers.taintscope in {path}")
    _write_json(path, cfg, dry)
    return True


def install_claude(dry: bool) -> None:
    print("Claude Code:")
    _write_json_mcp(_p("~/.claude.json"), "Claude Code", include_type=True, dry=dry)
    copy_skills(_p("~/.claude/skills"), dry)
    print("  tip: this repo also ships a project-scoped .mcp.json (approve it in-session).")


def install_cursor(dry: bool) -> None:
    print("Cursor:")
    _write_json_mcp(_p("~/.cursor/mcp.json"), "Cursor", include_type=False, dry=dry)
    print("  note: per-project rules ship in .cursor/rules/taintscope.mdc (project-scoped).")


def install_codex(dry: bool) -> None:
    print("OpenAI Codex:")
    path = _p("~/.codex/config.toml")
    existing = ""
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            existing = fh.read()
    if "[mcp_servers.taintscope]" in existing:
        print(f"  = Codex: MCP already configured ({path}).")
    else:
        args_toml = ", ".join(json.dumps(a) for a in MCP_ARGS)
        block = (
            "\n[mcp_servers.taintscope]\n"
            f"command = {json.dumps(MCP_COMMAND)}\n"
            f"args = [{args_toml}]\n"
        )
        print(f"  -> Codex: append [mcp_servers.taintscope] to {path}")
        if dry:
            print("      [dry-run] " + block.strip().replace("\n", " | "))
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            backup(path, dry)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(block)
    copy_skills(_p("~/.codex/skills"), dry)


def install_devin(dry: bool) -> None:
    print("Devin:")
    print("  Devin adds MCP servers in its web settings (Settings -> MCP), not a local file.")
    print("  Add a stdio server named 'taintscope' with:")
    print(f"      command: {MCP_COMMAND}")
    print(f"      args:    {' '.join(MCP_ARGS)}")
    print("  Devin reads AGENTS.md from the repo for how to use it. Make sure TaintScope")
    print("  is installed in the environment Devin runs in (add `pip install -e .` to setup).")


HARNESSES = {
    "claude": install_claude,
    "cursor": install_cursor,
    "codex": install_codex,
    "devin": install_devin,
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Wire TaintScope (MCP + skills) into AI agents.")
    for name in HARNESSES:
        ap.add_argument(f"--{name}", action="store_true", help=f"configure {name}")
    ap.add_argument("--all", action="store_true", help="configure every supported agent")
    ap.add_argument("--dry-run", action="store_true", help="show what would change, write nothing")
    args = ap.parse_args(argv)

    selected = [n for n in HARNESSES if getattr(args, n)]
    if args.all:
        selected = list(HARNESSES)
    if not selected:
        ap.print_help()
        print("\nPick at least one agent (e.g. --all, or --claude --codex).")
        return 2

    print(f"TaintScope agent installer  (MCP: {MCP_COMMAND} {' '.join(MCP_ARGS)})")
    if args.dry_run:
        print("  [dry-run] no files will be written\n")
    for name in selected:
        HARNESSES[name](args.dry_run)
        print()
    print("Done. Restart the agent so it picks up the new MCP server.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
