"""SARIF 2.1.0 reporter.

SARIF (Static Analysis Results Interchange Format) is the OASIS standard for
static-analysis output. Emitting it is what lets TaintScope plug into the
tools security teams already use:

* **GitHub code scanning** — upload the file with ``github/codeql-action/upload-sarif``
  and findings appear in the Security tab and inline on pull requests.
* **VS Code** — the *SARIF Viewer* extension renders findings with navigable
  source-to-sink code flows.
* **DefectDojo / other DAST-SAST aggregators** — import SARIF directly.

Each vulnerability category becomes a SARIF ``rule`` (carrying its CWE and
OWASP tags); each finding becomes a ``result`` whose ``codeFlows`` reproduce
the source → sink data-flow path the engine computed.
"""

from __future__ import annotations

import json
from typing import Dict, List, Optional, Tuple

from ..taint.categories import info_for, sarif_level_for

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_INFO_URI = "https://github.com/tal7aouy/taintscope"


def _split_location(loc: Optional[str]) -> Tuple[Optional[str], int]:
    """Parse an engine location string ``"path/to/file.php:42"``."""
    if not loc:
        return None, 1
    path, _, line = loc.rpartition(":")
    if path and line.isdigit():
        return path, int(line)
    return loc, 1


def _physical_location(loc: Optional[str]) -> Optional[dict]:
    uri, line = _split_location(loc)
    if uri is None:
        return None
    return {
        "artifactLocation": {"uri": uri},
        "region": {"startLine": max(line, 1)},
    }


def _flow_steps(finding) -> List[dict]:
    """Turn the rendered flow + known endpoints into SARIF threadFlow steps."""
    steps: List[dict] = []
    for label, loc in (
        (f"source: {finding.source}", finding.source_location),
        (f"sink: {finding.sink}", finding.sink_location),
    ):
        phys = _physical_location(loc)
        if phys is None:
            continue
        steps.append({
            "location": {
                "physicalLocation": phys,
                "message": {"text": label},
            }
        })
    return steps


def to_sarif(findings, tool_version: str = "0.0.0") -> dict:
    """Build a SARIF 2.1.0 document (as a dict) from findings."""
    rules: Dict[str, dict] = {}
    rule_index: Dict[str, int] = {}
    results: List[dict] = []

    for f in findings:
        cat = f.category
        if cat not in rules:
            meta = info_for(cat)
            rule_index[cat] = len(rules)
            rules[cat] = {
                "id": cat,
                "name": meta.title.replace(" ", ""),
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "helpUri": meta.cwe_url,
                "help": {"text": f"{meta.description}\n\nRemediation: {meta.remediation}"},
                "defaultConfiguration": {"level": sarif_level_for(meta.severity)},
                "properties": {
                    "tags": ["security", f"external/cwe/cwe-{meta.cwe_id}", meta.owasp],
                    "cwe": meta.cwe,
                    "owasp": meta.owasp,
                    "security-severity": _security_severity(meta.severity),
                    "precision": "medium",
                },
            }

        result = {
            "ruleId": cat,
            "ruleIndex": rule_index[cat],
            "level": sarif_level_for(f.severity),
            "message": {"text": f.message},
            "properties": {
                "severity": f.severity,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "source": f.source,
                "sink": f.sink,
                "confidence": f.confidence,
                "detector": f.detector,
            },
        }
        phys = _physical_location(f.sink_location)
        if phys is not None:
            result["locations"] = [{"physicalLocation": phys}]
        steps = _flow_steps(f)
        if steps:
            result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
        results.append(result)

    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TaintScope",
                        "informationUri": _INFO_URI,
                        "version": tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _security_severity(severity: str) -> str:
    """GitHub code scanning uses a 0.0-10.0 CVSS-like score."""
    return {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0"}.get(severity, "5.5")


def write_sarif(findings, path: str, tool_version: str = "0.0.0") -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(to_sarif(findings, tool_version), fh, indent=2)
