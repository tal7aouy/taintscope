"""Tests for the TaintScope MCP server (protocol handshake + tools)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from taintscope import __version__
from taintscope.mcp_server import TOOLS, _handle

FIXTURES = Path(__file__).parent / "fixtures"


def test_initialize_echoes_protocol_and_server_info():
    resp = _handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"}})
    assert resp["id"] == 1
    r = resp["result"]
    assert r["protocolVersion"] == "2025-06-18"
    assert r["serverInfo"] == {"name": "taintscope", "version": __version__}
    assert "tools" in r["capabilities"]


def test_notifications_get_no_response():
    assert _handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_tools_list_exposes_all_tools():
    resp = _handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == set(TOOLS)
    for t in resp["result"]["tools"]:
        assert t["description"] and "inputSchema" in t


def test_tools_call_taint_scan_returns_findings():
    resp = _handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "taint_scan",
                               "arguments": {"paths": [str(FIXTURES / "python" / "vuln.py")]}}})
    result = resp["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert payload["findings"], "expected findings from the vulnerable fixture"
    assert all("cwe" in f for f in payload["findings"])


def test_tools_call_scan_source_inline():
    code = "import os\ndef f():\n    os.system(input())\n"
    resp = _handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "taint_scan_source",
                               "arguments": {"code": code, "lang": "python"}}})
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert any(f["category"] == "RCE" for f in payload["findings"])


def test_tools_call_unknown_tool_is_error():
    resp = _handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                    "params": {"name": "nope", "arguments": {}}})
    assert "error" in resp


def test_categories_and_rules_tools():
    cats = json.loads(_handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                               "params": {"name": "taint_categories", "arguments": {}}})
                      ["result"]["content"][0]["text"])
    assert cats["SQLi"]["cwe"] == "CWE-89"
    rules = json.loads(_handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                "params": {"name": "taint_rules", "arguments": {}}})
                       ["result"]["content"][0]["text"])
    assert rules["php"]["sinks"] and rules["python"]["sources"]


def test_unknown_method_returns_method_not_found():
    resp = _handle({"jsonrpc": "2.0", "id": 8, "method": "bogus/method"})
    assert resp["error"]["code"] == -32601


def test_stdio_round_trip_as_subprocess():
    """End-to-end: the real process reads stdin lines and writes responses."""
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "taintscope.mcp_server"],
        input="\n".join(lines) + "\n",
        capture_output=True, text=True, timeout=60,
    )
    out = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    ids = {m.get("id") for m in out}
    assert ids == {1, 2}  # init + tools/list; the notification produced nothing
