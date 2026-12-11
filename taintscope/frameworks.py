"""Framework profiles — the knowledge that makes the heuristic analyzers
(access control, CSRF, mass assignment) framework-aware.

The taint engine works on raw language sources/sinks. The *structural*
analyzers, by contrast, need to know framework conventions: which functions are
request-reachable entry points, what an authorization check looks like, what a
state-changing DB operation looks like, and how request input is read. Those
conventions differ per framework, so they live here as a ``FrameworkProfile``.

A profile is intentionally a bag of name sets plus a small ``is_entry_point``
heuristic. It is never exact — these analyzers surface *candidates*
(``confidence="needs-review"``) for an agent or human to judge, so a profile
aims for recall, and the triage layer provides precision. See DESIGN.md.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .ast.base import FunctionDef, Node


@dataclass
class FrameworkProfile:
    name: str
    language: str
    # Method/function names that constitute an authorization check.
    auth_guards: Set[str] = field(default_factory=set)
    # Names that validate an anti-CSRF token / nonce.
    csrf_guards: Set[str] = field(default_factory=set)
    # State-changing DB/model operations (writes) — the sensitive triggers.
    write_sinks: Set[str] = field(default_factory=set)
    # Record-read operations — used for IDOR-read candidates (noisier).
    read_sinks: Set[str] = field(default_factory=set)
    # Method names that read request input (used to flag "request-keyed" ops).
    request_readers: Set[str] = field(default_factory=set)
    # Receiver hints: a request_reader only counts as request input when its
    # receiver renders to one of these (e.g. "input", "uri" for $this->input).
    request_receivers: Set[str] = field(default_factory=set)
    # Whether this profile supports entry-point / guard analysis at all.
    supports_guard_analysis: bool = True

    def is_entry_point(self, fn: FunctionDef) -> bool:
        """Heuristic: is this function a request-reachable handler?

        Overridden per framework. Default: public-looking methods of a class.
        """
        return bool(fn.is_method and fn.name and not fn.name.startswith("_") and
                    fn.name not in ("__construct", "__get", "__set"))


# --------------------------------------------------------------------------- #
# Profiles
# --------------------------------------------------------------------------- #

def _generic() -> FrameworkProfile:
    # No framework knowledge -> guard analysis disabled (would be pure noise).
    return FrameworkProfile(name="generic", language="any", supports_guard_analysis=False)


def _codeigniter() -> FrameworkProfile:
    """CodeIgniter 3 — the base of Perfex CRM (and many PHP CRMs)."""
    return FrameworkProfile(
        name="codeigniter",
        language="php",
        auth_guards={
            # CodeIgniter / Perfex common authorization helpers.
            "is_logged_in", "is_staff_logged_in", "is_client_logged_in",
            "is_admin", "staff_can", "has_permission", "check_permission",
            "app_init", "access_denied", "show_404", "ci_access_denied",
            "staff_cant", "is_gdpr", "admin_init", "init_head",
        },
        csrf_guards={
            "csrf_verify", "do_action_csrf", "verify_csrf", "csrf_show_error",
            "security", "get_csrf_hash", "valid_csrf",
        },
        write_sinks={"insert", "update", "delete", "insert_batch", "update_batch",
                     "replace", "set", "query", "simple_query", "truncate"},
        # Note: bare "get" is intentionally excluded — it collides with the
        # request reader $this->input->get(); get_where/row/result stay.
        read_sinks={"get_where", "row", "row_array", "result",
                    "result_array", "find"},
        request_readers={"get", "post", "get_post", "input", "cookie",
                         "server", "segment", "rsegment", "raw_input_stream"},
        request_receivers={"input", "uri", "security"},
    )


def _wordpress() -> FrameworkProfile:
    """WordPress — entry points are hard to detect statically (registered via
    add_action/REST), so guard analysis is left conservative (off by default);
    the WP sanitizers already live in the taint rules."""
    return FrameworkProfile(
        name="wordpress",
        language="php",
        auth_guards={"current_user_can", "is_user_logged_in", "user_can",
                     "map_meta_cap", "auth_redirect"},
        csrf_guards={"wp_verify_nonce", "check_admin_referer", "check_ajax_referer"},
        write_sinks={"insert", "update", "delete", "query", "replace"},
        read_sinks={"get_results", "get_row", "get_var", "get_col"},
        request_readers=set(),
        request_receivers=set(),
        supports_guard_analysis=False,
    )


_PROFILES = {
    "generic": _generic,
    "codeigniter": _codeigniter,
    "perfex": _codeigniter,   # Perfex CRM == CodeIgniter 3 conventions
    "wordpress": _wordpress,
}


def get_profile(name: str) -> FrameworkProfile:
    factory = _PROFILES.get((name or "generic").lower(), _generic)
    return factory()


def available_profiles() -> List[str]:
    return sorted(_PROFILES)


def detect_profile(programs) -> FrameworkProfile:
    """Best-effort auto-detection from the parsed programs.

    ``programs`` is a list of (lang, path, Node) as the engine collects them.
    Looks for cheap signals; defaults to generic when unsure.
    """
    php_names: Set[str] = set()
    paths = []
    for lang, path, program in programs:
        paths.append(path.lower())
        if lang != "php":
            continue
        for node in program.walk():
            n = node.attrs.get("name")
            if isinstance(n, str):
                php_names.add(n)

    joined_paths = " ".join(paths)
    # Perfex / CodeIgniter signals.
    ci_signals = {"get_instance", "is_staff_logged_in", "is_client_logged_in", "staff_can"}
    if ci_signals & php_names or "application/controllers" in joined_paths or "perfex" in joined_paths:
        return _codeigniter()
    # WordPress signals.
    wp_signals = {"add_action", "wp_enqueue_script", "current_user_can", "register_rest_route"}
    if wp_signals & php_names or "wp-content" in joined_paths:
        return _wordpress()
    return _generic()
