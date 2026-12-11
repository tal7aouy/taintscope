# TaintScope design: finding the bugs that matter in a CRM

This document is the honest capability model for TaintScope beyond classic
taint analysis — how it approaches **access control / IDOR, CSRF, mass
assignment, weak crypto, business logic, and race conditions**, and why the
design is shaped the way it is.

## The core truth

A whole class of real application risk — *"should this user be allowed to do
this to this object?"* — is a question about **intent**. Intent is not in the
code; the code is what the developer *wrote*, not what they *meant*. Therefore:

> No static analyzer can soundly decide access control, business logic, or race
> conditions. Any tool that claims a "100% find rate" for these is lying.

What a tool *can* do is find the **structural patterns** that correlate with
these bugs, cheaply and with high recall, and then put a reasoner in the loop to
judge each candidate against intent. That reasoner, in 2026, is the coding agent
itself (Claude, Codex, Cursor, Devin) — no paid classification API required.

## Two-layer architecture

```
            ┌─────────────────────────── Layer 1: deterministic finders ───────────────────────────┐
            │  taint engine            structural analyzers (framework-aware, taintscope/analyzers)  │
            │  source → sink flows     crypto misuse · missing-guard (authz/IDOR) · CSRF · mass-assign│
            │  confidence = "firm"     confidence = "needs-review"  (candidates: high recall)         │
            └───────────────────────────────────────────┬──────────────────────────────────────────┘
                                                         │ findings (firm) + candidates (needs-review)
            ┌────────────────────────────────────────────▼─────────────────────────────────────────┐
            │                    Layer 2: agent reasoning  (skills + subagents)                      │
            │  audit-orchestrator fans out one subagent per class/module; each reads the code and    │
            │  applies hunt-access-control / hunt-logic / hunt-crypto / taint-hunt + taint-triage     │
            │  → confirm / drop / downgrade against INTENT → ranked report; learns into memory        │
            └───────────────────────────────────────────────────────────────────────────────────────┘
```

- **Layer 1 is cheap, deterministic, and dumb.** It never claims a candidate is
  a bug. It optimizes recall and tags everything `needs-review`.
- **Layer 2 is where precision comes from.** Reading the code and the auth model
  is the only way to answer the intent question, and it's exactly what an agent
  is good at. Subagents keep each decision in a small, focused context; memory
  keeps the verdicts and the learned false-positive patterns across runs.

This mirrors how modern SAST + LLM pipelines cut false positives dramatically —
the engine proposes, the reasoner disposes.

## What each class gets, and how much to trust it

| Class | Layer-1 detector | Precision of the detector | Who actually decides it |
|---|---|---|---|
| SQLi / RCE / XSS / LFI / SSRF / Open redirect / Deserialization | taint engine (data flow) | **Firm** — a traced flow (still verify the sanitizer) | `taint-hunt` + `taint-triage` |
| Weak / misused crypto | `analyzers/crypto.py` (pattern) | **Fairly high** — primitive is the tell; *use* must be confirmed | `hunt-crypto` |
| Broken access control / IDOR | `analyzers/guards.py` (entry point + sensitive op − guard) | **Candidate** — recall-oriented | `hunt-access-control` (ownership/intent) |
| CSRF | `analyzers/guards.py` (state-change − token check) | **Candidate, noisy** — global CSRF config not seen | `hunt-access-control` (confirm global setting) |
| Mass assignment | heuristic / grep surface | **Candidate** | `hunt-logic` |
| Business logic (price/role tamper, workflow bypass, replay) | *none* — surface location only | **Not detectable statically** | `hunt-logic` (agent reasoning) |
| Race / TOCTOU | *none* — pattern hints only | **Not detectable statically** | `hunt-logic` (agent reasoning) |

The `confidence` field on every finding (`firm` / `needs-review`) and the
`detector` field (`taint` / `crypto` / `access-control` / `csrf`) carry this
distinction into the JSON, SARIF, and terminal output, so nobody mistakes a
candidate for a confirmed bug.

## Framework profiles

The structural analyzers need framework conventions (what's an entry point, what
a guard looks like, what a DB write is). Those live in
[`taintscope/frameworks.py`](../taintscope/frameworks.py) as `FrameworkProfile`s.
Shipping: `generic` (guard analysis off — would be noise), `codeigniter` /
`perfex` (Perfex CRM is CodeIgniter 3), and `wordpress`. Profiles are
auto-detected from code signals, or forced with `--profile` / the MCP `profile`
argument. Adding a profile is the main way to make the structural layer sharp on
a new stack — it's a bag of name-sets, not code.

## Honest limits (unchanged by this design)

- Receiver-blind method resolution (no type inference) → the structural layer
  uses name sets and light receiver hints; it will over- and under-flag.
- No framework routing graph, no cross-file alias/ownership analysis → entry
  points and ownership predicates are heuristics, confirmed by the agent.
- Business logic and races are **surfaced, not solved**. The tool's value there
  is directing a reviewer's attention, not a verdict.

## Why not "just make the scanner smarter"?

Because the missing information (intent, the authorization model, the intended
state machine) is not in the AST. Pouring more heuristics into Layer 1 raises
false positives without ever reaching a verdict. The leverage is the Layer-2
reasoner — which is why the skills and subagent orchestration are first-class,
not an afterthought.
