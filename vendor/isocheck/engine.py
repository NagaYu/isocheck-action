"""The deterministic core: a pure function ``(inputs, snapshots) → report``.

``analyze`` takes already-parsed layers (filesystem I/O done at the edge by
``loader.py``), composes them, runs S1–S5, applies the snapshot staleness
downgrade, aggregates, and returns the versioned report dict + exit code
(SPEC §4). No network, no clock beyond the injected ``analyzed_at``, no hidden
reads (DECISIONS D-12).
"""

from __future__ import annotations

from datetime import date

from .checks import ClassResult, run_checks
from .composition import compose_layers
from .epm import Layer
from .severity import ALL_CLASSES
from .verdict import aggregate
from .version import ISOCHECK_VERSION, SCHEMA_VERSION


# Which EPM provenance fields decide each class. If the winning source of any
# of these is a stale vendor snapshot, the class is downgraded to INDETERMINATE
# — including a PASS, so a stale default is never a silent pass (SPEC §5).
_CLASS_PROV_KEYS = {
    "S1": ["namespaces.network"],
    "S2": [],  # vendor snapshots never inject env/credential mounts
    "S3": ["egress"],
    "S4": ["skills_store"],
    "S5": [
        "privileged",
        "user",
        "seccomp",
        "apparmor",
        "docker_sock",
        "allow_priv_escalation",
        "namespaces.pid",
        "namespaces.ipc",
        "namespaces.network",
    ],
}


def _apply_staleness(results: dict[str, ClassResult], epm, stale_vendor_paths: set) -> None:
    if not stale_vendor_paths:
        return
    for cls, keys in _CLASS_PROV_KEYS.items():
        res = results.get(cls)
        if res is None or res.verdict not in ("PASS", "FINDING"):
            continue
        decided_by_stale = any(
            (epm.provenance.get(k) and epm.provenance[k].winning_source in stale_vendor_paths)
            for k in keys
        )
        if decided_by_stale:
            res.verdict = "INDETERMINATE"
            res.note = (
                (res.note + " | " if res.note else "")
                + "downgraded to INDETERMINATE: decided by a stale vendor snapshot "
                "(SPEC §5 staleness rule)"
            )
            res.composition_regression = None


def analyze(
    layers: list[Layer],
    analyzed_at: str,
    fail_severity: str = "High",
    stale_vendor_paths: set | None = None,
    snapshots_used: list[dict] | None = None,
    unresolved: list[dict] | None = None,
) -> tuple[dict, int]:
    epm, regressions = compose_layers(layers)

    # unresolved references (an override named but not supplied) force the
    # affected analysis to INDETERMINATE rather than a false clean pass.
    for u in unresolved or []:
        epm.unresolved.append(u)

    results = run_checks(epm, regressions)
    _apply_staleness(results, epm, stale_vendor_paths or set())

    if epm.unresolved:
        # a missing referenced file can hide any class → block the verdict
        for res in results.values():
            if res.verdict == "PASS":
                res.verdict = "INDETERMINATE"
                res.note = (res.note + " | " if res.note else "") + (
                    "INDETERMINATE: a referenced file was not supplied "
                    f"({', '.join(sorted(u.get('ref','?') for u in epm.unresolved))})"
                )

    overall, exit_code = aggregate(results, fail_severity)

    findings = [
        results[c].as_finding()
        for c in ALL_CLASSES
        if results[c].verdict in ("FINDING", "INDETERMINATE")
    ]

    report = {
        "isocheck_version": ISOCHECK_VERSION,
        "schema_version": SCHEMA_VERSION,
        "analyzed_at": analyzed_at,
        "fail_severity": fail_severity,
        "inputs": epm.sources,
        "snapshots_used": sorted(
            snapshots_used or [], key=lambda s: s.get("vendor", "")
        ),
        "unresolved_references": sorted(
            epm.unresolved, key=lambda u: u.get("ref", "")
        ),
        "effective_posture": epm.summary(),
        "findings": findings,
        # notes on classes that PASS (e.g. the D-10 "intent: unstated" posture,
        # the SPEC §1 S5 A1 firewall-capability exemption) — disclosed, never
        # silent. Additive key; the rest of the shape is unchanged.
        "class_notes": {
            c: results[c].note
            for c in ALL_CLASSES
            if results[c].verdict == "PASS" and results[c].note
        },
        "class_verdicts": {c: results[c].verdict for c in ALL_CLASSES},
        "overall": overall,
        "exit_code": exit_code,
    }
    return report, exit_code
