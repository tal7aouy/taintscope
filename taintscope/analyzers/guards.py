"""Missing-guard analyzer: access control (incl. IDOR) and CSRF candidates.

The pattern this detects is the single biggest source of real CRM risk:

    a request-reachable handler performs a sensitive operation
    (DB write / record lookup) with NO authorization check
    (and/or no anti-CSRF check) anywhere on the path.

This is a *structural* check, not a data flow, and it is deliberately
high-recall: it flags the candidate so an agent/human can answer the question
static analysis cannot — *"is this handler supposed to be reachable by this
user, acting on this object?"* Every finding is ``confidence="needs-review"``.

Refinements that raise priority:
* the handler also reads a request-supplied id (``$this->input->get('id')`` /
  ``$this->uri->segment()``) and feeds a lookup -> likely **IDOR**;
* the operation is state-changing and no CSRF token is checked -> **CSRF**.
"""

from __future__ import annotations

from typing import Iterable, List, Set, Tuple

from ..ast.base import FunctionDef
from ..taint.engine import Finding
from . import call_name, iter_calls, make_finding, method_receiver


def guard_findings(all_funcs: Iterable[Tuple[FunctionDef, str]], profile) -> List[Finding]:
    findings: List[Finding] = []
    for fn, lang in all_funcs:
        if lang != profile.language and profile.language != "any":
            continue
        if not profile.is_entry_point(fn):
            continue

        calls = iter_calls(fn)
        called_names: Set[str] = {name for name, _ in calls}

        writes = called_names & profile.write_sinks
        reads = called_names & profile.read_sinks
        has_auth = bool(called_names & profile.auth_guards)
        has_csrf = bool(called_names & profile.csrf_guards)
        request_keyed = _reads_request(calls, profile)

        where = _handler_label(fn)
        loc = str(fn.location) if fn.location else None

        # --- Broken access control / IDOR ---------------------------------
        if (writes or reads) and not has_auth:
            op = sorted(writes) or sorted(reads)
            idor = request_keyed and bool(reads or writes)
            sev = "High" if (writes or idor) else "Medium"
            kind = "request-keyed object operation (possible IDOR)" if idor else "sensitive operation"
            findings.append(make_finding(
                category="BrokenAccessControl", language=lang,
                source=f"entry point {where}",
                sink=f"{', '.join(op)}()",
                location=loc, detector="access-control", severity=sev,
                flow=(f"Handler {where} performs a {kind} ({', '.join(op)}) with no "
                      f"authorization guard ({'/'.join(sorted(profile.auth_guards)[:4])}, …) "
                      f"on its path. Confirm this handler is meant to be reachable by the "
                      f"current user" + (", and that the looked-up record is scoped to that "
                      f"user/tenant (ownership predicate)." if idor else ".")),
            ))

        # --- CSRF (state-changing without a token check) ------------------
        if writes and not has_csrf:
            findings.append(make_finding(
                category="CSRF", language=lang,
                source=f"state-changing handler {where}",
                sink=f"{', '.join(sorted(writes))}()",
                location=loc, detector="csrf",
                flow=(f"Handler {where} changes state ({', '.join(sorted(writes))}) with no "
                      f"anti-CSRF token check ({'/'.join(sorted(profile.csrf_guards)[:3])}, …). "
                      f"Confirm framework CSRF protection is enabled globally; if not, this is "
                      f"forgeable from a third-party site."),
            ))
    return findings


def _reads_request(calls, profile) -> bool:
    if not profile.request_readers:
        return False
    for name, node in calls:
        if name not in profile.request_readers:
            continue
        if not profile.request_receivers:
            return True
        if method_receiver(node) in profile.request_receivers:
            return True
    return False


def _handler_label(fn: FunctionDef) -> str:
    if fn.class_name:
        return f"{fn.class_name}::{fn.name}"
    return fn.name
