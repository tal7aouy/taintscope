---
name: hunt-access-control
description: "Use to verify broken-access-control, IDOR, and CSRF candidates — 'is this an IDOR', 'can another user access this', 'is this endpoint authorized', 'missing permission check', 'is this CSRF-protected'. Reasons about intent and ownership on the handlers TaintScope's access-control analyzer flagged as needs-review. Pairs with audit-orchestrator and taint-triage."
license: MIT
metadata:
  version: 1.0.0
  category: security-engineering
  updated: 2026-12-11
  tool: taintscope
---

# Hunt Access Control — decide the questions a scanner can't

TaintScope's structural analyzer flags *candidates*: request-reachable handlers
that perform a sensitive operation with no authorization guard, act on a
request-supplied object id (possible IDOR), or change state with no CSRF check.
It cannot know whether that is *intended*. You can — by reading the code and the
app's authorization model. Confirm or drop each candidate.

> Authorized use only. You are reading source, not attacking a live system.

## Inputs

The `BrokenAccessControl` / `CSRF` candidates from `taint_scan ... audit=true`
(each has the handler `file:line`), and read access to those handlers plus the
app's auth helpers / base controllers / middleware.

## Missing authorization — confirm or drop

For each candidate handler:

1. **Is it really request-reachable?** Framework route / public controller
   method / registered endpoint? If it's internal-only (private helper, CLI,
   cron) → **drop**.
2. **Is there an authorization check the analyzer didn't recognize?** Look for:
   a guard call the profile doesn't list, a check in the **base controller
   constructor** (CodeIgniter `Admin_Controller::__construct` often gates the
   whole controller), route middleware, or an annotation. If a real check
   dominates the sensitive op → **drop** and suggest adding that guard name to
   the framework profile so it's not re-flagged.
3. **If there is genuinely no check → REPORT** "Missing authorization"
   (CWE-862). Impact = what the unauthorized caller can do (read/modify/delete
   which records).

## IDOR — the ownership question

When the handler looks up or mutates a record by a **request-supplied id**
(`?id=`, URL segment), the real question is **object-level** authorization:

- Find the lookup/query. Does it constrain the record to the current user /
  tenant? (`WHERE id = ? AND owner_id = <session_user>`, a scoped relationship,
  a `can_access($id)` check.)
- **No ownership predicate → REPORT IDOR** (CWE-639): "User A can pass User B's
  id and read/modify B's record." State what the object is (invoice, ticket,
  customer) and whether it's read or write (write = higher severity).
- Ownership predicate present → **drop**, noting the scoping you found.

## CSRF — confirm the global setting

The analyzer flags every state-changing handler with no explicit token check,
but most frameworks enforce CSRF globally.

- Check the framework config (CodeIgniter `$config['csrf_protection']`,
  Laravel `VerifyCsrfToken`, Django middleware). If CSRF is **on globally** and
  this route isn't excluded → **drop** (note where you confirmed it).
- If it's **off**, or this route is in an exclusion list, or it's a
  token-less API that relies on cookies → **REPORT CSRF** (CWE-352) with the
  forgeable action.

## Chains

An IDOR **write** on a handler that is **also** CSRF-unprotected = an attacker
forces a victim to mutate a third party's object with one link. Report the
chain at raised severity.

## Output

Per candidate: **REPORT / DROP** → reason → (for reports) CWE, handler
`file:line`, object & operation, concrete impact, fix. Feed confirmed items and
the drops' reasons back to `audit-orchestrator` for memory.

## Related skills

`audit-orchestrator` · `taint-triage` · `hunt-logic` (for logic-level authz).
