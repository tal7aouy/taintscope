"""Structural analyzers that complement the taint engine.

The taint engine finds *data flows* (source -> sink). These analyzers find
*structural risk patterns* that taint analysis cannot express:

* ``crypto``  — weak / misused cryptographic primitives (fairly precise).
* ``guards`` — request-reachable handlers missing an authorization or
  anti-CSRF check (missing-authorization / IDOR / CSRF *candidates*).

Everything the structural analyzers emit is a **candidate**
(``confidence="needs-review"``): a lead for an agent or human to confirm
against the code's intent. They favor recall; the triage layer (the
``taint-triage`` skill / a reviewer) provides precision. See DESIGN.md.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from ..ast.base import FunctionDef, Node
from ..taint.categories import info_for
from ..taint.engine import Finding


def make_finding(
    *,
    category: str,
    language: str,
    source: str,
    sink: str,
    location: Optional[str],
    flow: str,
    detector: str,
    confidence: str = "needs-review",
    severity: Optional[str] = None,
) -> Finding:
    meta = info_for(category)
    return Finding(
        language=language,
        category=category,
        sink=sink,
        source=source,
        sink_location=location,
        source_location=location,
        flow=flow,
        severity=severity or meta.severity,
        cwe=meta.cwe,
        owasp=meta.owasp,
        title=meta.title,
        remediation=meta.remediation,
        confidence=confidence,
        detector=detector,
    )


def call_name(node: Node) -> Optional[str]:
    """The callee name of a call node (function or method), or None."""
    if node.kind in ("FuncCall", "MethodCall", "StaticCall"):
        n = node.attrs.get("name")
        return n if isinstance(n, str) else None
    if node.kind == "Call":  # Python
        if not node.children:
            return None
        callee = node.children[0]
        if callee.kind == "Name":
            return callee.attrs.get("name")
        if callee.kind == "Attribute":
            return callee.attrs.get("attr")
    return None


def method_receiver(node: Node) -> Optional[str]:
    """For a PHP MethodCall, the receiver's trailing name.

    ``$this->input->get()`` -> ``"input"`` (the property fetched on $this).
    """
    if node.kind != "MethodCall" or not node.children:
        return None
    recv = node.children[0]
    if recv.kind == "PropertyFetch":
        n = recv.attrs.get("name")
        return n if isinstance(n, str) else None
    if recv.kind == "Variable":
        n = recv.attrs.get("name")
        return n if isinstance(n, str) else None
    return None


def iter_calls(fn: FunctionDef) -> List[Tuple[str, Node]]:
    """All (callee_name, node) call sites inside a function body."""
    out: List[Tuple[str, Node]] = []
    for node in fn.body.walk():
        name = call_name(node)
        if name:
            out.append((name, node))
    return out


def run_analyzers(all_funcs, programs, profile) -> List[Finding]:
    from .crypto import crypto_findings
    from .guards import guard_findings

    findings: List[Finding] = list(crypto_findings(all_funcs))
    if profile is not None and profile.supports_guard_analysis:
        findings += guard_findings(all_funcs, profile)
    return findings
