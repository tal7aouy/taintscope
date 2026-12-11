---
name: hunt-logic
description: "Use for the vulnerability classes no scanner can find on its own — business-logic flaws, mass assignment, price/quantity/role tampering, workflow/state bypass, and check-then-act race conditions (TOCTOU). 'business logic bug', 'can I tamper with the price', 'mass assignment', 'race condition', 'can I skip a step'. Agent-reasoning-led, using TaintScope only to locate the risk surfaces. Pairs with audit-orchestrator."
license: MIT
metadata:
  version: 1.0.0
  category: security-engineering
  updated: 2026-12-11
  tool: taintscope
---

# Hunt Logic — the risk the scanner cannot judge

Business logic, mass assignment, and race conditions are about **intent and
sequence**, not data flow. No static tool decides them; you do, by reasoning
about what the code is *supposed* to enforce. TaintScope helps only by pointing
you at the surfaces: request inputs, DB writes, money/role/quantity fields.

> Authorized use only — reasoning over source you may assess.

## 1. Find the surfaces (use the tools, then read)

- `taint_scan audit=true` → request-reachable handlers and their writes.
- Grep the code for sensitive fields and operations: `price`, `amount`, `total`,
  `qty`/`quantity`, `discount`, `balance`, `role`, `is_admin`, `permission`,
  `status`, `state`, `approved`, `owner`, `user_id`, `tenant`, `credit`,
  `refund`, `coupon`, `expir`.

Then **read the handlers**. The bug is always in what the code *fails* to check.

## 2. Mass assignment (CWE-915) — the one with a tell

Look for a **whole request array** bound into a model/record:
- PHP/CodeIgniter: `$this->db->insert('t', $this->input->post())`,
  `update(..., $_POST)`, `$row = (object)$_POST`.
- Laravel: `Model::create($request->all())` / `->fill($request->all())`
  without `$fillable`/`$guarded`.
- Django/Flask ORM: `Model(**request.form)`.

**REPORT** when there's no field allow-list between request and record: an
attacker adds `role=admin`, `is_approved=1`, `owner_id=<someone else>`,
`price=0` to the request. State which protected field is settable.

## 3. Business-logic tampering — question each assumption

For each sensitive handler, ask:
- **Trust in client input?** Is the price/total/discount taken from the request
  instead of recomputed server-side? (classic cart/checkout tamper.)
- **Missing bounds?** Negative quantities, negative amounts, integer overflow,
  quantity > stock, discount > 100%.
- **Workflow/state bypass?** Can a step be skipped — pay→ship without
  pay-confirmed; password reset without the token step; approve one's own
  request? Map the intended state machine and look for a transition reachable
  out of order.
- **Replay / idempotency?** Can the same coupon / refund / vote be submitted
  twice? Is there a uniqueness or one-time check?

**REPORT** with: the assumption violated, the exact request that violates it,
and the concrete gain (free/discounted goods, privilege, data).

## 4. Race conditions / TOCTOU (CWE-367, CWE-362)

Look for **check-then-act without a lock/transaction**:
- read balance/stock/coupon/quota → later write that depends on it, with no
  `SELECT ... FOR UPDATE`, DB transaction, or app lock in between;
- `file_exists()` then `fopen()`/`move_uploaded_file()` to the same path.

**REPORT** when two concurrent requests can interleave to double-spend, exceed a
limit, or win a TOCTOU window. State the interleaving.

## Discipline

- These are **assertions about intent** — before REPORT, write the one request
  (or two interleaved requests) that demonstrates the violation. If you can't,
  it's a *question for the developer*, not a finding; list it as such.
- Absence of findings here is weak assurance — say that explicitly.

## Output

Per item: **REPORT / QUESTION / CLEAR** → the assumption → the demonstrating
request(s) → impact → fix. Hand confirmed findings and open questions to
`audit-orchestrator`.

## Related skills

`audit-orchestrator` · `hunt-access-control` (object-level authz) · `taint-triage`.
