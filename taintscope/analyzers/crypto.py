"""Weak / misused cryptography detector (CWE-327 family).

Pattern-based and fairly precise: these primitives are broken or risky almost
wherever they appear for a security purpose. Insecure-randomness and hash use
are often benign (cache keys, filenames), so those are emitted as
``needs-review`` with a note telling the reviewer what to check.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Tuple

from ..ast.base import FunctionDef, Node
from ..taint.engine import Finding
from . import call_name, make_finding

# name -> (what it is, why it's risky)
_PHP_WEAK = {
    "md5": ("MD5", "weak hash (CWE-328) — trivially brute-forced; never for passwords/signatures"),
    "sha1": ("SHA-1", "weak hash (CWE-328) — collision-broken; never for passwords/signatures"),
    "crc32": ("CRC32", "not a cryptographic hash (CWE-328)"),
    "mcrypt_encrypt": ("mcrypt", "removed in PHP 7.2; broken defaults (CWE-327)"),
    "mcrypt_decrypt": ("mcrypt", "removed in PHP 7.2; broken defaults (CWE-327)"),
    "rand": ("rand()", "not a CSPRNG (CWE-338) — predictable if used for a token/secret"),
    "mt_rand": ("mt_rand()", "not a CSPRNG (CWE-338) — predictable if used for a token/secret"),
    "uniqid": ("uniqid()", "time-based, predictable (CWE-338) — not for tokens"),
    "lcg_value": ("lcg_value()", "not a CSPRNG (CWE-338)"),
}
_PY_WEAK = {
    "md5": ("hashlib.md5", "weak hash (CWE-328)"),
    "sha1": ("hashlib.sha1", "weak hash (CWE-328)"),
    "random": ("random.random", "not a CSPRNG (CWE-338) — use secrets for tokens"),
    "randint": ("random.randint", "not a CSPRNG (CWE-338) — use secrets for tokens"),
    "randrange": ("random.randrange", "not a CSPRNG (CWE-338)"),
    "choice": ("random.choice", "not a CSPRNG (CWE-338) — use secrets.choice for tokens"),
}

# Argument variable names that make weak hashing a High-severity password issue.
_SECRET_HINTS = ("pass", "pwd", "secret", "token", "key", "salt", "cred", "auth", "session")

# PHP loose-comparison node kinds (type juggling) — Expr_BinaryOp_Equal/NotEqual
# are not normalized, so they keep their raw PHP-Parser kind.
_LOOSE_CMP = {"Expr_BinaryOp_Equal", "Expr_BinaryOp_NotEqual"}
_HASH_CALLS = {"md5", "sha1", "hash", "crypt", "password_hash", "hash_hmac"}


def crypto_findings(all_funcs: Iterable[Tuple[FunctionDef, str]]) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for fn, lang in all_funcs:
        table = _PHP_WEAK if lang == "php" else _PY_WEAK
        for node in fn.body.walk():
            name = call_name(node)
            loc = str(node.location) if node.location else None
            # 1) Weak primitive used.
            if name in table:
                what, why = table[name]
                secret = _touches_secret(node)
                sev = "High" if (secret and ("hash" in why or "CSPRNG" in why)) else None
                key = ("crypto", name, loc)
                if key in seen:
                    continue
                seen.add(key)
                ctx = " used on a secret/credential value" if secret else ""
                findings.append(make_finding(
                    category="WeakCrypto", language=lang,
                    source=what, sink=f"{name}()",
                    location=loc, detector="crypto", severity=sev,
                    flow=f"{what}{ctx}: {why}. Verify this value is security-sensitive before acting.",
                ))
            # 2) Loose comparison of a hash (PHP type-juggling auth bypass).
            if lang == "php" and node.kind in _LOOSE_CMP:
                if _has_hash_child(node):
                    loc = str(node.location) if node.location else None
                    key = ("juggle", loc)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(make_finding(
                        category="WeakCrypto", language=lang,
                        source="loose == comparison of a hash",
                        sink="== / != on hash()",
                        location=loc, detector="crypto", severity="High",
                        flow="Hash compared with == / != (type juggling, CWE-697): "
                             "'0e...' magic-hash and type-coercion bypasses. Use hash_equals().",
                    ))
            # 3) ECB mode constant / cipher string.
            if node.kind in ("ConstFetch", "Name") and isinstance(node.attrs.get("name"), str):
                if "ECB" in node.attrs["name"].upper():
                    loc = str(node.location) if node.location else None
                    key = ("ecb", loc)
                    if key not in seen:
                        seen.add(key)
                        findings.append(make_finding(
                            category="WeakCrypto", language=lang,
                            source="ECB cipher mode", sink="ECB mode",
                            location=loc, detector="crypto", severity="Medium",
                            flow="ECB block-cipher mode leaks plaintext structure (CWE-327). "
                                 "Use an authenticated mode (AES-GCM).",
                        ))
    return findings


def _touches_secret(node: Node) -> bool:
    for sub in node.walk():
        if sub.kind in ("Variable", "Name"):
            nm = sub.attrs.get("name")
            if isinstance(nm, str) and any(h in nm.lower() for h in _SECRET_HINTS):
                return True
        if sub.kind == "String":
            v = sub.attrs.get("value")
            if isinstance(v, str) and any(h in v.lower() for h in _SECRET_HINTS):
                return True
    return False


def _has_hash_child(node: Node) -> bool:
    for sub in node.walk():
        if call_name(sub) in _HASH_CALLS:
            return True
    return False
