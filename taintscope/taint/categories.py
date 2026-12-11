"""Vulnerability category metadata: CWE, OWASP, severity, remediation.

Every finding carries a ``category`` (``SQLi``, ``RCE``, ...). This module is
the single source of truth that maps a category to the context security
engineers and researchers actually want on a finding:

* the **CWE** identifier (so findings can be triaged and deduplicated against
  other scanners and CVE data),
* the **OWASP Top 10 (2021)** bucket,
* a default **severity**,
* a human-readable **description** and **remediation** hint.

Keeping this out of ``rules.py`` means the rules stay a pure sink/source/
sanitizer knowledge base, and reporters (text, JSON, SARIF) all render
consistent metadata.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CategoryInfo:
    """Static metadata for one vulnerability category."""

    category: str
    title: str
    cwe: str          # e.g. "CWE-89"
    owasp: str        # e.g. "A03:2021-Injection"
    severity: str     # Critical | High | Medium | Low
    description: str
    remediation: str

    @property
    def cwe_id(self) -> int:
        """The numeric CWE id (``89`` for ``"CWE-89"``)."""
        try:
            return int(self.cwe.split("-", 1)[1])
        except (IndexError, ValueError):
            return 0

    @property
    def cwe_url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.cwe_id}.html"


CATEGORIES = {
    "SQLi": CategoryInfo(
        category="SQLi",
        title="SQL Injection",
        cwe="CWE-89",
        owasp="A03:2021-Injection",
        severity="High",
        description="Untrusted input is concatenated into a SQL statement, allowing an attacker to alter the query.",
        remediation="Use parameterized queries / prepared statements; never build SQL by string concatenation.",
    ),
    "RCE": CategoryInfo(
        category="RCE",
        title="Remote Code / OS Command Execution",
        cwe="CWE-78",
        owasp="A03:2021-Injection",
        severity="Critical",
        description="Untrusted input reaches a command or code execution primitive, allowing arbitrary code to run.",
        remediation="Avoid passing user input to shells/eval; use argument arrays and allow-lists, escape with shlex.quote / escapeshellarg.",
    ),
    "XSS": CategoryInfo(
        category="XSS",
        title="Cross-Site Scripting",
        cwe="CWE-79",
        owasp="A03:2021-Injection",
        severity="Medium",
        description="Untrusted input is reflected into an HTML response without encoding, allowing script injection.",
        remediation="Context-aware output encoding (htmlspecialchars / template auto-escaping); never echo raw request data.",
    ),
    "LFI": CategoryInfo(
        category="LFI",
        title="File Inclusion / Path Traversal",
        cwe="CWE-98",
        owasp="A03:2021-Injection",
        severity="High",
        description="Untrusted input controls a file path that is included, opened, or read, exposing local files or code.",
        remediation="Resolve against an allow-list of known paths; use basename()/realpath() and reject traversal sequences.",
    ),
    "Deserialization": CategoryInfo(
        category="Deserialization",
        title="Insecure Deserialization",
        cwe="CWE-502",
        owasp="A08:2021-Software and Data Integrity Failures",
        severity="Critical",
        description="Untrusted input is deserialized, which can instantiate arbitrary objects and trigger code execution.",
        remediation="Never deserialize untrusted data; use safe formats (JSON) and signed/validated payloads.",
    ),
    "HeaderInjection": CategoryInfo(
        category="HeaderInjection",
        title="HTTP Header / Response Splitting",
        cwe="CWE-113",
        owasp="A03:2021-Injection",
        severity="Medium",
        description="Untrusted input reaches an HTTP response header, enabling header injection or response splitting.",
        remediation="Strip CR/LF from header values; use framework header APIs that validate values.",
    ),
    "SSRF": CategoryInfo(
        category="SSRF",
        title="Server-Side Request Forgery",
        cwe="CWE-918",
        owasp="A10:2021-Server-Side Request Forgery",
        severity="High",
        description="Untrusted input controls the target of a server-side request, reaching internal services or metadata endpoints.",
        remediation="Validate against an allow-list of hosts; block private/link-local ranges and disable unneeded URL schemes.",
    ),
    "OpenRedirect": CategoryInfo(
        category="OpenRedirect",
        title="Open Redirect",
        cwe="CWE-601",
        owasp="A01:2021-Broken Access Control",
        severity="Low",
        description="Untrusted input controls a redirect destination, enabling phishing via a trusted domain.",
        remediation="Redirect only to a relative path or an allow-list of destinations.",
    ),
    "SSTI": CategoryInfo(
        category="SSTI",
        title="Server-Side Template Injection",
        cwe="CWE-1336",
        owasp="A03:2021-Injection",
        severity="High",
        description="Untrusted input is evaluated as a server-side template, which can lead to code execution.",
        remediation="Render untrusted data as data, not template source; use sandboxed/logic-less templates.",
    ),
    # --- Classes below are surfaced as *candidates* by heuristic analyzers,
    #     not traced data flows. They carry confidence="needs-review": an agent
    #     or human must confirm intent (see DESIGN.md). ---
    "BrokenAccessControl": CategoryInfo(
        category="BrokenAccessControl",
        title="Broken Access Control / Missing Authorization (incl. IDOR)",
        cwe="CWE-862",
        owasp="A01:2021-Broken Access Control",
        severity="High",
        description="A request-reachable handler performs a sensitive operation without an authorization check, or acts on a request-supplied object id without an ownership/tenant predicate (IDOR).",
        remediation="Enforce an authorization guard on every sensitive handler; scope object lookups to the authenticated user/tenant.",
    ),
    "CSRF": CategoryInfo(
        category="CSRF",
        title="Cross-Site Request Forgery",
        cwe="CWE-352",
        owasp="A01:2021-Broken Access Control",
        severity="Medium",
        description="A state-changing handler does not verify an anti-CSRF token, so a third-party site can force the action in a victim's session.",
        remediation="Require and validate a per-session CSRF token (or framework CSRF middleware) on all state-changing requests.",
    ),
    "MassAssignment": CategoryInfo(
        category="MassAssignment",
        title="Mass Assignment / Unsafe Object Binding",
        cwe="CWE-915",
        owasp="A08:2021-Software and Data Integrity Failures",
        severity="High",
        description="A whole request array is bound into a model/record without an allow-list, letting an attacker set fields they shouldn't (role, price, owner id).",
        remediation="Bind only an explicit allow-list of fields from request input; never pass the raw request array to insert/update.",
    ),
    "WeakCrypto": CategoryInfo(
        category="WeakCrypto",
        title="Weak / Misused Cryptography",
        cwe="CWE-327",
        owasp="A02:2021-Cryptographic Failures",
        severity="Medium",
        description="A broken or risky cryptographic primitive is used (weak hash for secrets, insecure randomness for tokens, ECB mode, hard-coded key/IV, loose hash comparison).",
        remediation="Use password_hash/bcrypt/argon2 for passwords, a CSPRNG for tokens, authenticated encryption (AES-GCM), and constant-time comparison.",
    ),
}


# SARIF severity "level" mapping.
_SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
}

# Rough numeric rank for `--fail-on` gating and sorting (higher = worse).
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def info_for(category: str) -> CategoryInfo:
    """Return metadata for a category, with a safe fallback for unknowns."""
    if category in CATEGORIES:
        return CATEGORIES[category]
    return CategoryInfo(
        category=category,
        title=category,
        cwe="CWE-20",
        owasp="A03:2021-Injection",
        severity="High",
        description=f"Untrusted input reaches a {category} sink.",
        remediation="Validate and sanitize untrusted input before it reaches this sink.",
    )


def severity_for(category: str) -> str:
    return info_for(category).severity


def sarif_level_for(severity: str) -> str:
    return _SARIF_LEVEL.get(severity, "warning")
