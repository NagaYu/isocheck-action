"""S1–S5 checks (SPEC §1). Checks read the EPM only — never the raw files."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..epm import EPM
from ..severity import CLASS_SEVERITY
from . import core


@dataclass
class ClassResult:
    cls: str
    verdict: str  # PASS | FINDING | NOT_APPLICABLE | INDETERMINATE
    severity: str
    facts: list[str] = field(default_factory=list)
    provenance: Optional[dict] = None
    note: Optional[str] = None
    composition_regression: Optional[dict] = None

    def as_finding(self) -> dict:
        d = {
            "class": self.cls,
            "verdict": self.verdict,
            "severity": self.severity,
            "facts": self.facts,
            "provenance": self.provenance or {},
        }
        if self.composition_regression:
            d["composition_regression"] = self.composition_regression
        if self.note:
            d["note"] = self.note
        return d


_CHECK_FNS = {
    "S1": core.check_s1,
    "S2": core.check_s2,
    "S3": core.check_s3,
    "S4": core.check_s4,
    "S5": core.check_s5,
}


def run_checks(epm: EPM, regressions: dict) -> dict[str, ClassResult]:
    """Run every class check and attach composition_regression to any class
    that is a FINDING and has a detected regression."""
    results: dict[str, ClassResult] = {}
    for cls, fn in _CHECK_FNS.items():
        res = fn(epm)
        res.severity = CLASS_SEVERITY[cls]
        if res.verdict == "FINDING" and cls in regressions:
            res.composition_regression = regressions[cls]
        results[cls] = res
    return results
