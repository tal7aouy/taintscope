"""Output reporters for TaintScope findings (JSON, SARIF)."""

from .sarif import to_sarif, write_sarif

__all__ = ["to_sarif", "write_sarif"]
