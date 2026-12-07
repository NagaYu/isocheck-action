"""Fixed per-class severities (SPEC §1) and their ordering.

Severity is fixed per class and environment-independent (DECISIONS D-11). It is
never computed from context.
"""

from __future__ import annotations

CLASS_SEVERITY = {
    "S1": "High",
    "S2": "High",
    "S3": "High",
    "S4": "Medium",
    "S5": "Critical",
}

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

CLASS_TITLE = {
    "S1": "Metadata-endpoint reachability",
    "S2": "Env-secret leakage into the session",
    "S3": "Egress default posture",
    "S4": "Inter-session persistence",
    "S5": "Privileged defaults",
}

ALL_CLASSES = ("S1", "S2", "S3", "S4", "S5")
