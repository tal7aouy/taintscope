"""Tests for the structural analyzers (crypto, access control, CSRF) and the
framework profiles. These sit alongside the taint-engine tests; the analyzers
emit confidence='needs-review' candidates, which these tests assert on."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from taintscope.frameworks import detect_profile, get_profile
from taintscope.taint.engine import TaintEngine

FIXTURES = Path(__file__).parent / "fixtures"


def _php_available() -> bool:
    if not shutil.which("php"):
        return False
    dumper = Path(__file__).resolve().parent.parent / "php-ast" / "dump_ast.php"
    if not (dumper.parent / "vendor" / "autoload.php").exists():
        return False
    proc = subprocess.run(["php", str(dumper), str(FIXTURES / "php" / "sqli_basic.php")],
                          capture_output=True, text=True)
    return proc.returncode == 0


PHP_OK = _php_available()
php_only = pytest.mark.skipif(not PHP_OK, reason="PHP-Parser dumper not installed")


def _cats(findings, category):
    return [f for f in findings if f.category == category]


# --------------------------------------------------------------------------- #
# Crypto (Python — no PHP needed)
# --------------------------------------------------------------------------- #

def test_weak_crypto_python():
    e = TaintEngine(enable_analyzers=True)
    findings = e.analyze_paths([str(FIXTURES / "python" / "crypto_weak.py")])
    weak = _cats(findings, "WeakCrypto")
    assert weak, "expected a WeakCrypto finding (md5/random)"
    assert all(f.confidence == "needs-review" for f in weak)
    assert any("md5" in f.sink.lower() for f in weak)
    # md5 on a value named `pw` is a password context -> High.
    assert any(f.severity == "High" for f in weak)


def test_analyzers_off_by_default():
    e = TaintEngine()  # enable_analyzers defaults False
    findings = e.analyze_paths([str(FIXTURES / "python" / "crypto_weak.py")])
    assert not _cats(findings, "WeakCrypto")


# --------------------------------------------------------------------------- #
# Profiles
# --------------------------------------------------------------------------- #

def test_profile_lookup_and_aliases():
    assert get_profile("perfex").name == "codeigniter"       # alias
    assert get_profile("codeigniter").supports_guard_analysis
    assert not get_profile("generic").supports_guard_analysis


# --------------------------------------------------------------------------- #
# Access control / CSRF (PHP / CodeIgniter)
# --------------------------------------------------------------------------- #

@php_only
def test_access_control_and_csrf_codeigniter():
    e = TaintEngine(enable_analyzers=True, profile_name="codeigniter")
    findings = e.analyze_paths([str(FIXTURES / "php" / "codeigniter_crm.php")])

    ac = _cats(findings, "BrokenAccessControl")
    flagged = {f.source for f in ac}
    # The unguarded delete() and the IDOR-read view() are flagged...
    assert any("Invoices::delete" in s for s in flagged)
    assert any("Invoices::view" in s for s in flagged)
    # ...but safe_delete() has staff_can()/access_denied() and must NOT be.
    assert not any("safe_delete" in s for s in flagged)

    csrf = _cats(findings, "CSRF")
    assert csrf and all(f.confidence == "needs-review" for f in csrf)


@php_only
def test_crypto_type_juggling_php():
    e = TaintEngine(enable_analyzers=True, profile_name="codeigniter")
    findings = e.analyze_paths([str(FIXTURES / "php" / "codeigniter_crm.php")])
    weak = _cats(findings, "WeakCrypto")
    assert any("==" in f.source for f in weak), "expected a loose hash-comparison finding"
    assert any(f.sink == "md5()" for f in weak)


@php_only
def test_auto_detects_codeigniter():
    # The fixture uses staff_can() -> auto-detection should pick codeigniter.
    e = TaintEngine(enable_analyzers=True)  # no explicit profile
    e.analyze_paths([str(FIXTURES / "php" / "codeigniter_crm.php")])
    assert e.profile.name == "codeigniter"
