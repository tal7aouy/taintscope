"""Tests for the reporting, metadata, rule-coverage and CLI-gating features.

These complement ``test_engine.py`` (which verifies core detection) by
covering the integration surface that makes TaintScope usable in a pipeline:
CWE/OWASP metadata, SARIF output, call-style sources, SSRF coverage,
custom rules, and ``--fail-on`` exit-code logic.
"""

from __future__ import annotations

import json
from pathlib import Path

from taintscope.cli import _exit_code
from taintscope.report.sarif import to_sarif, _split_location
from taintscope.taint.categories import CATEGORIES, info_for, sarif_level_for
from taintscope.taint.engine import Finding, TaintEngine
from taintscope.taint.rules import default_php_rules, default_py_rules, merge_rules_file

FIXTURES = Path(__file__).parent / "fixtures"


def _find(findings, category, sink=None):
    return [f for f in findings if f.category == category and (sink is None or f.sink == sink)]


# --------------------------------------------------------------------------- #
# Category metadata
# --------------------------------------------------------------------------- #

def test_every_category_has_cwe_and_owasp():
    for cat, info in CATEGORIES.items():
        assert info.cwe.startswith("CWE-")
        assert info.cwe_id > 0
        assert "2021" in info.owasp
        assert info.severity in {"Critical", "High", "Medium", "Low"}


def test_known_cwe_ids():
    assert info_for("SQLi").cwe == "CWE-89"
    assert info_for("RCE").cwe == "CWE-78"
    assert info_for("XSS").cwe == "CWE-79"
    assert info_for("SSRF").cwe == "CWE-918"


def test_unknown_category_fallback():
    info = info_for("TotallyMadeUp")
    assert info.cwe.startswith("CWE-")  # does not crash, returns a default


# --------------------------------------------------------------------------- #
# Call-style sources + SSRF coverage
# --------------------------------------------------------------------------- #

def test_call_sources_and_ssrf():
    findings = TaintEngine().analyze_paths([str(FIXTURES / "python" / "sources_and_ssrf.py")])
    ssrf = _find(findings, "SSRF", sink="urlopen")
    assert ssrf, f"expected SSRF via urlopen, got {[f.to_dict() for f in findings]}"
    assert "getenv" in ssrf[0].source
    rce = _find(findings, "RCE", sink="os.system")
    assert rce and "input" in rce[0].source


# --------------------------------------------------------------------------- #
# SARIF
# --------------------------------------------------------------------------- #

def _sample_findings():
    return TaintEngine().analyze_paths([str(FIXTURES / "python" / "vuln.py")])


def test_sarif_shape_is_valid():
    doc = to_sarif(_sample_findings(), tool_version="9.9.9")
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "TaintScope"
    assert driver["version"] == "9.9.9"
    # Every result references a declared rule by id and index.
    rule_ids = {r["id"] for r in driver["rules"]}
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
    # Rules carry CWE tags for GitHub code scanning.
    for r in driver["rules"]:
        assert any(t.startswith("external/cwe/") for t in r["properties"]["tags"])


def test_sarif_location_parsing():
    assert _split_location("a/b/c.php:42") == ("a/b/c.php", 42)
    assert _split_location(None) == (None, 1)


def test_sarif_level_mapping():
    assert sarif_level_for("Critical") == "error"
    assert sarif_level_for("Medium") == "warning"
    assert sarif_level_for("Low") == "note"


# --------------------------------------------------------------------------- #
# Custom rules
# --------------------------------------------------------------------------- #

def test_custom_rules_merge(tmp_path):
    php, py = default_php_rules(), default_py_rules()
    n_before = len(py.sinks)
    spec = {"python": {"sinks": [{"name": "my_sink", "category": "RCE", "tainted_arg": 0}]}}
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps(spec))
    merge_rules_file(php, py, str(rules_file))
    assert len(py.sinks) == n_before + 1
    assert py.sink_for("my_sink").category == "RCE"


# --------------------------------------------------------------------------- #
# Exit-code gating
# --------------------------------------------------------------------------- #

def _fake(sev):
    return Finding(language="python", category="X", sink="s", source="src",
                   sink_location=None, source_location=None, flow="", severity=sev)


def test_fail_on_logic():
    crit = [_fake("Critical")]
    med = [_fake("Medium")]
    assert _exit_code([], "any") == 0
    assert _exit_code(crit, "any") == 1
    assert _exit_code(crit, "never") == 0
    assert _exit_code(med, "critical") == 0   # below threshold -> clean exit
    assert _exit_code(crit, "critical") == 1
    assert _exit_code(med, "high") == 0
    assert _exit_code(med, "medium") == 1
