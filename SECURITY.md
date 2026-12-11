# Security Policy

## Scope

TaintScope is a static-analysis tool. This policy covers vulnerabilities in
**TaintScope itself** (for example: a crafted input file that causes code
execution in the scanner, or a path-handling flaw). It does **not** cover
vulnerabilities that TaintScope *reports* in code you scan.

## Reporting a vulnerability

Please report security issues privately rather than opening a public issue:

- Use **GitHub Security Advisories** → *Report a vulnerability* on this
  repository, **or**
- open a minimal issue asking for a private contact channel (no details).

Include enough to reproduce: TaintScope version, OS/PHP/Python versions, a
minimal sample input, and the observed vs. expected behavior.

We aim to acknowledge reports within a few days and will coordinate a fix and
disclosure timeline with you.

## Supported versions

TaintScope is pre-1.0; security fixes land on `main` and in the latest release.

## Responsible use

TaintScope is intended for defensive security work, research, and auditing
code you own or are explicitly authorized to assess. Scanning or attacking
systems without permission is your responsibility, not the project's.
