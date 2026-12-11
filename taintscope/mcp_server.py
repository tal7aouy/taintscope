"""TaintScope MCP server — exposes the taint engine over the Model Context
Protocol so any MCP-capable agent (Claude Code, Codex, Cursor, Devin, …) can
run source-to-sink analysis as a tool.

Design goals:

* **Zero extra dependencies.** This is a self-contained stdio JSON-RPC server
  (newline-delimited messages, UTF-8). It needs only ``taintscope`` itself — no
  ``mcp`` SDK, no network — so an agent can launch it with
  ``python3 -m taintscope.mcp_server`` wherever TaintScope is installed.
* **Read-only and offline.** Every tool analyzes code on disk or passed inline.
  Nothing is sent anywhere; no LLM is called. Agents bring their own reasoning.

Tools exposed:

* ``taint_scan``         — scan files/directories, return findings as JSON.
* ``taint_scan_source`` — scan an inline code snippet (PHP or Python).
* ``taint_rules``        — list the active sources / sinks / sanitizers.
* ``taint_categories``  — the category → CWE / OWASP / severity table.

Run directly for a smoke test::

    echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
        | python3 -m taintscope.mcp_server
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .taint.categories import CATEGORIES, SEVERITY_RANK
from .taint.engine import TaintEngine

PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "taintscope"


# --------------------------------------------------------------------------- #
# Tool implementations
# --------------------------------------------------------------------------- #

def _collect(paths: List[str], lang: str) -> List[str]:
    from .cli import _collect_files

    return _collect_files(paths, lang)


def _engine(rules_file: Optional[str], audit: bool = False, profile: Optional[str] = None) -> TaintEngine:
    kwargs = {"enable_analyzers": audit, "profile_name": profile}
    if not rules_file:
        return TaintEngine(**kwargs)
    from .taint.rules import default_php_rules, default_py_rules, merge_rules_file

    php, py = default_php_rules(), default_py_rules()
    merge_rules_file(php, py, rules_file)
    return TaintEngine(php_rules=php, py_rules=py, **kwargs)


def _filter_sev(findings, min_severity: Optional[str]):
    if not min_severity:
        return findings
    floor = SEVERITY_RANK.get(min_severity.capitalize(), 0)
    return [f for f in findings if SEVERITY_RANK.get(f.severity, 0) >= floor]


def tool_taint_scan(args: Dict[str, Any]) -> Dict[str, Any]:
    paths = args.get("paths") or []
    if isinstance(paths, str):
        paths = [paths]
    lang = args.get("lang", "auto")
    files = _collect(list(paths), lang)
    if not files:
        return {"summary": "No PHP/Python files found to scan.", "findings": [], "scanned_files": 0}
    engine = _engine(args.get("rules_file"), audit=bool(args.get("audit", False)), profile=args.get("profile"))
    findings = _filter_sev(engine.analyze_paths(files), args.get("min_severity"))
    out = _result(findings, scanned=len(files), parse_errors=len(getattr(engine, "parse_errors", [])))
    if engine.profile is not None:
        out["framework_profile"] = engine.profile.name
    return out


def tool_taint_scan_source(args: Dict[str, Any]) -> Dict[str, Any]:
    code = args.get("code", "")
    lang = args.get("lang", "")
    if lang not in ("php", "python"):
        raise ValueError("`lang` must be 'php' or 'python' for taint_scan_source")
    import os
    import tempfile

    suffix = ".php" if lang == "php" else ".py"
    fd, tmp = tempfile.mkstemp(suffix=suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(code)
        engine = _engine(args.get("rules_file"))
        findings = _filter_sev(engine.analyze_paths([tmp]), args.get("min_severity"))
        return _result(findings, scanned=1, parse_errors=len(getattr(engine, "parse_errors", [])))
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def tool_taint_rules(args: Dict[str, Any]) -> Dict[str, Any]:
    from .taint.rules import default_php_rules, default_py_rules

    def dump(rules):
        return {
            "sources": [{"name": s.name, "category": s.category, "is_call": s.is_call} for s in rules.sources],
            "sinks": [{"name": s.name, "category": s.category, "tainted_arg": s.tainted_arg} for s in rules.sinks],
            "sanitizers": [{"name": s.name, "category": s.category} for s in rules.sanitizers],
        }

    return {"php": dump(default_php_rules()), "python": dump(default_py_rules())}


def tool_taint_categories(args: Dict[str, Any]) -> Dict[str, Any]:
    return {
        cat: {
            "title": info.title,
            "cwe": info.cwe,
            "cwe_url": info.cwe_url,
            "owasp": info.owasp,
            "severity": info.severity,
            "description": info.description,
            "remediation": info.remediation,
        }
        for cat, info in CATEGORIES.items()
    }


def _result(findings, scanned: int, parse_errors: int) -> Dict[str, Any]:
    by_sev: Dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {
        "summary": f"{len(findings)} finding(s) across {scanned} file(s).",
        "counts_by_severity": by_sev,
        "scanned_files": scanned,
        "parse_errors": parse_errors,
        "findings": [f.to_dict() for f in findings],
    }


TOOLS = {
    "taint_scan": {
        "fn": tool_taint_scan,
        "description": "Run TaintScope over files or directories and return CWE-tagged findings with data-flow paths. Taint flows (SQLi, RCE, XSS, LFI, SSRF, …) are confidence='firm'. Set audit=true to also run structural analyzers (access control / IDOR, CSRF, weak crypto), which return confidence='needs-review' candidates you must verify in context.",
        "schema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "description": "Files or directories to scan (.php/.py auto-discovered)."},
                "lang": {"type": "string", "enum": ["auto", "php", "python"], "default": "auto"},
                "audit": {"type": "boolean", "description": "Also run access-control/IDOR, CSRF and weak-crypto analyzers (needs-review candidates)."},
                "profile": {"type": "string", "description": "Framework profile for audit: auto (default), codeigniter, perfex, wordpress, generic."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Only return findings at or above this severity."},
                "rules_file": {"type": "string", "description": "Optional path to a custom rules JSON file."},
            },
            "required": ["paths"],
        },
    },
    "taint_scan_source": {
        "fn": tool_taint_scan_source,
        "description": "Scan an inline code snippet (that you already have in context) for taint flows, without writing a file yourself. Specify lang=php|python.",
        "schema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "lang": {"type": "string", "enum": ["php", "python"]},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
            },
            "required": ["code", "lang"],
        },
    },
    "taint_rules": {
        "fn": tool_taint_rules,
        "description": "List the active sources, sinks and sanitizers for PHP and Python so you know what TaintScope can and cannot see before interpreting results.",
        "schema": {"type": "object", "properties": {}},
    },
    "taint_categories": {
        "fn": tool_taint_categories,
        "description": "Return the vulnerability-category table: CWE id, OWASP 2021 bucket, default severity and remediation for each category TaintScope reports.",
        "schema": {"type": "object", "properties": {}},
    },
}


# --------------------------------------------------------------------------- #
# JSON-RPC / MCP plumbing
# --------------------------------------------------------------------------- #

def _handle(message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return a JSON-RPC response dict, or None for notifications."""
    method = message.get("method")
    mid = message.get("id")
    params = message.get("params") or {}

    # Notifications (no id) get no response.
    if mid is None and method and method.startswith("notifications/"):
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion") or PROTOCOL_VERSION
        return _ok(mid, {
            "protocolVersion": client_proto,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": __version__},
            "instructions": "TaintScope static taint analysis for PHP/Python. Call taint_scan on a path, then verify each finding's source->sink path in the code before reporting it.",
        })

    if method == "ping":
        return _ok(mid, {})

    if method == "tools/list":
        tools = [
            {"name": name, "description": spec["description"], "inputSchema": spec["schema"]}
            for name, spec in TOOLS.items()
        ]
        return _ok(mid, {"tools": tools})

    if method == "tools/call":
        name = params.get("name")
        spec = TOOLS.get(name)
        if spec is None:
            return _err(mid, -32602, f"Unknown tool: {name}")
        try:
            payload = spec["fn"](params.get("arguments") or {})
            text = json.dumps(payload, indent=2, ensure_ascii=False)
            return _ok(mid, {"content": [{"type": "text", "text": text}], "isError": False})
        except Exception as exc:  # surface tool errors as an MCP tool error result
            return _ok(mid, {"content": [{"type": "text", "text": f"TaintScope tool error: {exc}"}], "isError": True})

    if mid is None:
        return None  # unknown notification
    return _err(mid, -32601, f"Method not found: {method}")


def _ok(mid, result) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid, code, msg) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": msg}}


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdin.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps(_err(None, -32700, "Parse error")) + "\n")
            sys.stdout.flush()
            continue
        response = _handle(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
