# Contributing to TaintScope

Thanks for helping make TaintScope better. The most valuable contributions are
**new detection rules**, **language front-ends**, and **reporters** — plus the
fixtures and tests that prove they work.

## Getting set up

```bash
git clone https://github.com/tal7aouy/taintscope && cd taintscope
pip install -e ".[dev]"
cd php-ast && composer install && cd ..   # needed for the PHP front-end + PHP tests
pytest -q                                 # should pass (PHP tests skip without composer)
```

Read [CLAUDE.md](CLAUDE.md) first — it documents the architecture and the
invariants the engine relies on. Breaking those silently breaks detection.

## Ways to contribute

### Add a source, sink, or sanitizer
Edit [`taintscope/taint/rules.py`](taintscope/taint/rules.py).

- A **sink** needs `name`, a `category` that exists in
  [`categories.py`](taintscope/taint/categories.py), and `tainted_arg`
  (`-1` means "any argument is dangerous").
- A **sanitizer** clears taint for one `category` only.
- A **call-style source** (its *return value* is tainted, like `input()`)
  needs `is_call=True`.

### Add a vulnerability category
Add an entry to `CATEGORIES` in `categories.py` with its **CWE**, **OWASP
2021** bucket, default **severity**, description and remediation. Every
reporter (terminal, JSON, SARIF) then picks it up automatically.

### Add a language front-end
Create `taintscope/ast/<lang>_parser.py` exposing `parse_file()` and
`extract_functions()` that emit the shared `Node` IR, plus a
`default_<lang>_rules()` bundle. Wire it into `engine.analyze_paths` and
`cli._collect_files`.

## Every change needs a test

A new detection without a test is considered unfinished. Add:

1. a minimal **vulnerable fixture** under `tests/fixtures/<lang>/`, and
2. an assertion in `tests/` that the expected finding is produced (and, where
   relevant, that a sanitized variant produces *none*).

```bash
pytest -q          # all tests must pass before you open a PR
```

## Style

- Python **3.9+**, `from __future__ import annotations`, type hints, dataclasses.
- Docstrings explain *why*, matching the existing house style.
- No new runtime dependency without a clear justification.
- Keep optional layers (DB/API/LLM) importable lazily and off by default.

## Pull requests

1. Branch off `main`.
2. Keep PRs focused; describe what the rule/feature detects and why it's safe
   (no new false negatives for existing fixtures).
3. Make sure `pytest -q` is green and, for rule changes, run the tool against
   `examples/` to sanity-check output.

## Responsible use

TaintScope is for defensive security, research, and auditing code you own or
are authorized to assess. Don't use it against systems without permission.
