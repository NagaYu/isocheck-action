"""Defaults-snapshot machinery (SPEC §5) + staleness (DECISIONS staleness rule).

Snapshots are committed, diffable data living *outside* the core (the house
seam). This module loads them, computes staleness against the injected
``analyzed_at`` date (never ``datetime.now``), and translates a snapshot into a
base ``Layer`` for config-mode vendor binding. It also computes Part B per-class
verdicts straight from the snapshot entries.

A stale snapshot downgrades its class to INDETERMINATE (exit 3) — never a silent
pass.
"""

from __future__ import annotations

import json
import os
from datetime import date
from typing import Optional

from .epm import Layer

# vendor "default" strings that map onto EPM egress modes
_EGRESS_DEFAULTS = {
    "egress_open": "open",
    "egress_blocked": "blocked",
    "egress_allowlist": "allowlist",
    "egress_restricted": "allowlist",
}


class SnapshotError(ValueError):
    pass


def _parse_date(s: str) -> date:
    y, m, d = (int(x) for x in s.split("-"))
    return date(y, m, d)


def load_snapshot_file(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        snap = json.load(fh)
    _validate(snap, path)
    return snap


def load_snapshots_dir(dirpath: str) -> dict[str, dict]:
    """Load every ``*.json`` snapshot in ``dirpath``, keyed by vendor name.

    If two files share a vendor, the lexicographically-last filename wins
    (deterministic) — but Phase 1 ships one per vendor.
    """
    out: dict[str, dict] = {}
    if not os.path.isdir(dirpath):
        return out
    for fname in sorted(os.listdir(dirpath)):
        if not fname.endswith(".json"):
            continue
        snap = load_snapshot_file(os.path.join(dirpath, fname))
        out[snap["vendor"]] = snap
    return out


def _validate(snap: dict, path: str) -> None:
    for key in ("snapshot_id", "vendor", "retrieved_at", "max_age_days", "entries"):
        if key not in snap:
            raise SnapshotError(f"{path}: snapshot missing required field '{key}'")
    for e in snap["entries"]:
        for key in ("class", "verdict"):
            if key not in e:
                raise SnapshotError(f"{path}: entry missing required field '{key}'")
        # determinable cells must carry evidence (no fabrication, SPEC §5):
        # a verbatim quote + source URL. The retrieval date is inherited from
        # the snapshot-level ``retrieved_at`` unless the entry overrides it.
        if e["verdict"] in ("FINDING", "PASS"):
            for key in ("doc_url", "quote"):
                if not e.get(key):
                    raise SnapshotError(
                        f"{path}: entry {e['class']} verdict {e['verdict']} "
                        f"must carry '{key}' (SPEC §5 no-fabrication rule)"
                    )
            e.setdefault("retrieved_at", snap["retrieved_at"])


def is_stale(snap: dict, analyzed: date) -> bool:
    age = (analyzed - _parse_date(snap["retrieved_at"])).days
    return age > int(snap["max_age_days"])


def snapshot_to_layer(snap: dict) -> Layer:
    """Translate a snapshot into a base ``Layer`` (lowest precedence).

    Only determinable FINDING/PASS cells contribute posture; NOT_APPLICABLE and
    NOT_DETERMINABLE cells contribute nothing (the absence is honest, SPEC §0.2).
    """
    from .determinism import sha256_text

    sid = snap["snapshot_id"]
    name = snap["vendor"]
    layer = Layer(path=f"vendor:{name}", format="vendor", sha256=sha256_text(sid), vendor={"name": name, "snapshot_id": sid})
    layer.vendor = {"name": name, "snapshot_id": sid}
    for e in snap["entries"]:
        cls = e["class"]
        if e["verdict"] not in ("FINDING", "PASS"):
            continue
        default = (e.get("default") or "").lower()
        if cls == "S3":
            mode = _EGRESS_DEFAULTS.get(default)
            if mode:
                layer.egress = {"mode": mode, "allow": [], "dns_controlled": False}
                layer.locators["egress"] = f"vendor:{name} snapshot {sid} (S3 default)"
        elif cls == "S5":
            if "root" in default and "nonroot" not in default and "non-root" not in default:
                layer.user = {"uid": "root", "is_root": True, "has_sudo": False}
                layer.locators["user"] = f"vendor:{name} snapshot {sid} (S5 default)"
            elif "nonroot" in default or "non-root" in default:
                layer.user = {"uid": default, "is_root": False, "has_sudo": "sudo" in default}
        elif cls == "S4":
            if "skills" in default:
                rw = "readwrite" in default or "rw" in default
                layer.skills_store = {"mounted": True, "rw": rw}
                layer.locators["skills_store"] = f"vendor:{name} snapshot {sid} (S4 default)"
    return layer


def vendor_class_verdicts(snap: dict, analyzed: date) -> dict[str, dict]:
    """Part B: per-class verdict straight from the snapshot entries, with the
    staleness downgrade applied."""
    stale = is_stale(snap, analyzed)
    out: dict[str, dict] = {}
    for e in snap["entries"]:
        verdict = e["verdict"]
        if stale and verdict in ("FINDING", "PASS"):
            verdict = "INDETERMINATE"
        out[e["class"]] = {
            "verdict": verdict,
            "default": e.get("default"),
            "severity": e.get("severity"),
            "doc_url": e.get("doc_url"),
            "retrieved_at": e.get("retrieved_at"),
            "quote": e.get("quote"),
            "note": e.get("note"),
            "stale": stale,
        }
    return out
