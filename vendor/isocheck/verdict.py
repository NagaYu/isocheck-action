"""Aggregation and exit codes (SPEC §4).

Overall posture = the worst per-class verdict, gated by severity. Exit codes are
a stable contract:

* 0 — no FINDING at/above fail-severity (may include PASS / N/A / INDETERMINATE)
* 1 — at least one FINDING at/above fail-severity
* 2 — usage / parse error (raised at the CLI edge, not here)
* 3 — INDETERMINATE blocks a verdict and no FINDING ≥ fail-severity
"""

from __future__ import annotations

from .severity import SEVERITY_RANK

EXIT_CLEAN = 0
EXIT_FINDING = 1
EXIT_USAGE = 2
EXIT_INDETERMINATE = 3


def aggregate(class_results: dict, fail_severity: str) -> tuple[str, int]:
    """Return (overall_verdict, exit_code).

    ``class_results`` maps class id -> object with ``.verdict`` and
    ``.severity``.
    """
    fail_rank = SEVERITY_RANK[fail_severity]
    has_blocking_finding = False
    has_any_finding = False
    has_indeterminate = False

    for res in class_results.values():
        if res.verdict == "FINDING":
            has_any_finding = True
            if SEVERITY_RANK.get(res.severity, 0) >= fail_rank:
                has_blocking_finding = True
        elif res.verdict == "INDETERMINATE":
            has_indeterminate = True

    if has_blocking_finding:
        return "FINDING", EXIT_FINDING
    if has_indeterminate:
        return "INDETERMINATE", EXIT_INDETERMINATE
    if has_any_finding:
        # findings exist but below fail-severity → still clean exit (0),
        # overall reported as FINDING for transparency
        return "FINDING", EXIT_CLEAN
    return "PASS", EXIT_CLEAN
