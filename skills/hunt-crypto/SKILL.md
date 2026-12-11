---
name: hunt-crypto
description: "Use to confirm weak/misused cryptography findings — 'is this crypto safe', 'weak hash', 'md5/sha1 password', 'insecure random token', 'ECB mode', 'hardcoded key', 'timing-safe comparison'. Judges whether each WeakCrypto candidate from TaintScope is used for a security purpose, and specifies the fix. Pairs with audit-orchestrator."
license: MIT
metadata:
  version: 1.0.0
  category: security-engineering
  updated: 2026-12-11
  tool: taintscope
---

# Hunt Crypto — confirm the candidate is actually a security use

TaintScope's crypto analyzer flags weak primitives (MD5/SHA-1, non-CSPRNG
randomness, ECB, loose hash comparison). Some are genuine; some are benign
(a cache key, a non-security checksum). Your job is to decide which, and give
the exact fix.

## For each WeakCrypto candidate

1. **Open the site.** What is the value used for?
2. **Decide security-relevance:**

| Candidate | Vulnerable when… | Fix |
|---|---|---|
| `md5` / `sha1` of a password | it's password storage/verification | `password_hash()`/`password_verify()` (bcrypt/argon2) |
| `md5` / `sha1` of a token/signature | it protects integrity/auth | HMAC-SHA-256 (`hash_hmac`) with a secret key |
| `md5` / `sha1` for a cache key / etag / filename | not security-relevant | **drop** (note it's non-security) |
| `rand` / `mt_rand` / `uniqid` / `random.random` | output is a token, password-reset code, session id, nonce | CSPRNG: `random_bytes()` / `random_int()` / `secrets` |
| `rand` family for a non-secret (shuffle, jitter) | not security-relevant | **drop** |
| loose `==` on a hash (PHP) | authentication/verification | `hash_equals()` (constant-time); it also fixes `0e…` magic-hash juggling |
| ECB mode | any confidentiality use | authenticated mode: AES-256-GCM |
| hard-coded key / IV | any real use | load from secret store; random IV per message |

3. **REPORT** the security-relevant ones (CWE-327/328/338/321/697 as fitting)
   with the exact replacement; **drop** the benign ones with a one-line reason.

## Discipline

The primitive alone isn't the bug — the *use* is. A `drop` here ("md5 is a
cache key") is as valuable as a report: feed it back to `audit-orchestrator` so
the next scan doesn't re-raise it.

## Related skills

`audit-orchestrator` · `taint-triage`.
