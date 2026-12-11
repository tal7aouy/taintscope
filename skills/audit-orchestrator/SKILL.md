---
name: audit-orchestrator
description: "Use to run a full security audit of a PHP/Python app (CRM, admin panel, API) end to end — 'audit this whole app', 'full security review', 'find all the vulnerabilities in this CRM', 'pentest this codebase'. Detects the framework, runs TaintScope (taint flows + structural candidates), fans out one subagent per vulnerability class / module to verify in context, persists results to memory, and produces a ranked report. Delegates to taint-hunt, hunt-access-control, hunt-logic, hunt-crypto and taint-triage."
license: MIT
metadata:
  version: 1.0.0
  category: security-engineering
  updated: 2026-12-11
  tool: taintscope
---

# Audit Orchestrator — whole-app security review with subagents + memory

You are the lead of a security audit. TaintScope gives you two kinds of leads:
**firm** data-flow findings (injection classes) and **needs-review** structural
candidates (access control / IDOR, CSRF, weak crypto). Your job is to turn the
whole codebase into a *verified, ranked, de-duplicated* report by coordinating
focused subagents — not to eyeball a scanner dump.

> **Authorized use only.** Audit code the user owns or is authorized to assess.

## The honest model (read this first)

Static analysis **cannot decide** access control, business logic, or race
conditions on its own — they depend on intent. So this audit is two layers:

- **Deterministic finders** (TaintScope) surface candidates cheaply.
- **Agent reasoning** (you + subagents reading the code) decides what's real.

Treat every `needs-review` candidate as *"a place to look"*, never as a
confirmed bug. Treat a clean scan as *"no candidates in what we modeled"*,
never as *"secure"*.

## Step 1 — Orient and check memory

1. **Recall.** Check memory for prior audit state of this repo: the framework
   profile used, already-confirmed findings, and known false-positive patterns.
   Don't re-investigate what a previous run already resolved.
2. **Detect the framework.** Call `taint_scan` with `audit: true` once on the
   repo root and read `framework_profile`. If it's `generic` but you recognize
   the stack (CodeIgniter/Perfex, WordPress, Laravel, Django/Flask), re-run with
   an explicit `profile`. For Perfex CRM use `profile: "perfex"`.
3. **Scope.** Confirm paths, languages, and any severity floor with the user.

## Step 2 — Scan

Call `taint_scan` with `{ paths: [root], audit: true, profile: <detected> }`.
You now have, in one payload:
- `findings` with `confidence: "firm"` — injection flows (SQLi/RCE/XSS/LFI/SSRF/…).
- `findings` with `confidence: "needs-review"` — BrokenAccessControl (incl.
  IDOR), CSRF, WeakCrypto candidates.
- `counts_by_severity`, `parse_errors` (if > 0, files were skipped — say so).

If the codebase is large, scan per top-level module/directory so you can
delegate by module.

## Step 3 — Fan out subagents (the core)

Partition the work and spawn **one subagent per group**, in parallel, so no
single context holds the whole codebase. Partition by **vulnerability class**
(small/medium apps) or by **module × class** (large apps):

| Group | Subagent brief | Skill it applies |
|---|---|---|
| Injection flows (firm) | Verify each source→sink in code; drop sanitized. | `taint-hunt` + `taint-triage` |
| Access control / IDOR | For each unguarded/ request-keyed handler, decide if it's reachable by the wrong user / acts on another tenant's object. | `hunt-access-control` |
| CSRF | Confirm whether global CSRF protection is enabled; flag only genuinely unprotected state-changers. | `hunt-access-control` (CSRF section) |
| Crypto | Confirm each weak primitive is used for a security purpose. | `hunt-crypto` |
| Business logic / mass-assignment / race | Reason about intent on the risk surfaces the scan can't judge. | `hunt-logic` |

Give each subagent a **tight brief**: the exact candidates (with `file:line`),
the files to read, the skill to apply, and the instruction *"return only
confirmed findings, each with file:line, a one-line impact, and a fix; drop the
rest with a reason."* Do not pass your conclusions — let it read the code.

If you have no subagent/Task tool, do the groups yourself sequentially, one at
a time, applying the same per-group skill.

## Step 4 — Merge, rank, de-duplicate

Collect the subagent reports. Then:
- **De-dupe** findings that describe the same root cause at the same location.
- **Rank** by adjusted severity (use `taint-triage`'s rubric). A verified
  BrokenAccessControl/IDOR on a sensitive object outranks a reflected XSS.
- **Chain**: note where findings compose (e.g. IDOR + missing CSRF on the same
  write = forgeable cross-tenant mutation) — chains raise severity.

## Step 5 — Persist to memory

Write back, so the next run is faster and consistent:
- the framework profile chosen for this repo;
- **confirmed findings** (location, class, severity) — the audit's state;
- **false-positive patterns** learned (e.g. "`md5()` in `legacy/cache.php` is a
  cache key, not a secret"; "CSRF is globally enabled in `config/config.php`")
  so you don't re-flag them;
- any **unmodeled sanitizer/sink** worth adding to a TaintScope `--rules` file.

## Step 6 — Report

Produce one ranked report: per finding → class · CWE · severity · confidence ·
`file:line` (source→sink or handler) · one-line impact · fix. Then:
- a **coverage section**: framework profile, what was and wasn't modeled, skipped
  files (`parse_errors`), and classes assessed by reasoning vs. by the scanner;
- a one-line honest bottom line (e.g. "N verified, M candidates dropped;
  business-logic surfaces reviewed by hand, not exhaustively").

## Proactive triggers

- `parse_errors > 0` → report partial coverage.
- Same unmodeled sanitizer causes several drops → propose a `--rules` entry.
- IDOR candidate + CSRF candidate on the same handler → surface the chain.
- `framework_profile == generic` on an obvious framework → re-scan with a profile.

## Related skills

`taint-hunt` · `hunt-access-control` · `hunt-logic` · `hunt-crypto` ·
`taint-triage`.
