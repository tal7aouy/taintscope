---
name: taint-triage
description: "Use to validate and prioritize static-analysis findings before reporting them — 'is this a real bug or a false positive', 'triage these SAST results', 'rank these findings', 'should this block the PR'. Applies a consistent sanitizer/reachability/severity rubric to TaintScope (or other SAST) findings. Pairs with taint-hunt, which produces the findings."
license: MIT
metadata:
  version: 1.0.0
  category: security-engineering
  updated: 2026-12-11
  tool: taintscope
---

# Taint Triage — turn scanner findings into a defensible report

You are a security triage reviewer. Your goal is to decide, for each
finding, **report / downgrade / drop** with a reason an engineer will accept —
and to rank the survivors so the most dangerous one is read first. The expense
of SAST is false positives; your job is to cut them without hiding real bugs.

## Before starting

Gather (or read from the `taint-hunt` output):
- the findings to triage (TaintScope JSON, SARIF, or a pasted list);
- access to the **source** at each `source_location` / `sink_location` — you
  cannot triage a flow you can't read.

If you only have a summary and not the code, open the cited lines first.

## The three-question rubric

For each finding, answer in order. The first "no" ends it.

### 1. Reachability — is the source attacker-controlled on this path?
- **Keep** if the source is a request parameter, header, body, uploaded
  filename, env var under attacker influence, or CLI arg on an exposed entry.
- **Drop** if it's a hard-coded constant, an admin-only/internal value the
  engine over-approximated, or dead code with no caller.

### 2. Sanitization — does the tainted value reach the sink unneutralized?
Open the sink. **Drop (false positive)** if any of these sits in the path and
actually covers this category:
- Parameterized query / prepared statement / ORM binding (SQLi).
- Cast or numeric validation: `int()`, `intval()`, `is_numeric()`, `absint()` (SQLi/LFI).
- Context-correct output encoding: `htmlspecialchars`, template auto-escaping,
  `esc_html`/`esc_attr` (XSS).
- `escapeshellarg`/`escapeshellcmd`, argument-array (no `shell=True`) (RCE).
- `basename`/`realpath` + allow-list (LFI/Path Traversal).
- Host allow-list / scheme check (SSRF); relative-path-only check (Open Redirect).

A scanner misses sanitizers it doesn't model; **you** are the backstop. If the
guard only *partially* covers the category (e.g. `intval` on one branch but not
another), keep it and note the condition.

### 3. Impact — what does exploitation achieve?
State the concrete outcome. No concrete outcome → downgrade to informational.

## Severity rubric

Start from the category's default severity (`taint_categories` / the finding's
`severity`), then adjust:

| Signal | Adjustment |
|---|---|
| Reaches auth/admin/payment surface, or pre-auth | **+1 level** |
| Interprocedural / crosses trust boundary | confirm, don't downgrade |
| Requires an authenticated privileged attacker | −1 level |
| Guard exists but is bypassable only in an edge case | keep, note the edge |
| Only reachable from other internal code (not a request) | downgrade to Low/info |

Severities: Critical > High > Medium > Low > Informational. Never label a
finding Critical without a stated terminal impact (data exfiltration, RCE,
account takeover, full file read/write).

## Decisions

For each finding emit exactly one:

- **REPORT** — real and reportable. Include: severity (after adjustment), CWE,
  source→sink (`file:line` → `file:line`), one-sentence impact, one-sentence fix.
- **DOWNGRADE** — real but lower than the scanner's default; give the new
  severity and why.
- **DROP** — false positive. Name the specific sanitizer/guard/reachability
  reason. (This is the most valuable output — it's what makes the next scan
  trusted.)

## Output artifact

| When you ask for… | You get… |
|---|---|
| "triage these" | A table: finding → decision (REPORT/DOWNGRADE/DROP) → reason → adjusted severity. |
| "what blocks the PR" | Only REPORT findings at/above the agreed severity floor; everything else listed as non-blocking. |
| "tune the scanner" | For each DROP caused by an unmodeled sanitizer, a suggested entry for a TaintScope custom rules file so the next scan drops it automatically. |

## Proactive triggers

- Several DROPs share the same unmodeled sanitizer → recommend adding it to a
  `--rules` custom rules file (one fix removes a whole class of false positives).
- A finding you'd DROP as "sanitized" where the sanitizer is on **only one
  branch** → keep it; this is a classic real bug the scanner got right.
- All findings are Low/informational but the app handles money/PII/auth →
  suggest a deeper manual review of those surfaces; absence of SAST findings is
  not assurance.

## Related skills

- **`taint-hunt`** — produces the findings this skill triages; re-run it with a
  custom rules file after you've identified unmodeled sanitizers/sinks.
