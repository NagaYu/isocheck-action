"""The Action's exit code (BUSINESS-PHASE1-DESIGN.md §9.4, R-18; §9.3 for the free tier's report-only fallback).

Per target, the detector's code is first given the meaning the settings ask for:

  detector code                  | Action code for that target
  0                              | 0
  1  (FINDING >= fail-severity)  | 1
  3  (INDETERMINATE only)        | `indeterminate: warn` (default, D-18 / A2) -> 0 and a warning; `fail` -> 3
  2  (input error of the target) | `on-input-error: fail` (default) -> 2; `warn` -> 0 and a warning
  no verdict (internal error)    | `on-error: warn` (default) -> 0 and a warning; `fail` -> 2

and the Action returns the heaviest over all targets in the order 2 > 1 > 3 > 0. With the defaults this is the
design's rule as written (collect the detector's codes, take the heaviest, then 3 -> 0). Applying the settings per
target first only matters for `on-input-error: warn`: an input error of one target must not hide a FINDING of
another (BUSINESS-PHASE2-2.md §5).

Before any target runs:
  * vendor/MANIFEST.json mismatch -> 2, the detector is not run, never covered by on-error (§9.4);
  * an invalid input of the Action (`targets` syntax, an unknown option value, `path` or `out-dir` unusable) -> 2.

Report-only (free tier asked for `mode: diff` or `org`, §9.3): 1 and 3 become 0; input errors keep their meaning
("入力の誤りだけは 2").

The step output `exit-code` is the heaviest *detector* code (verdict codes and detector input errors; a target with
no verdict is not counted, its process code means nothing), before any setting is applied; 2 when the run stopped
before the detector (MANIFEST mismatch or an invalid input).
"""

ORDER = (2, 1, 3, 0)   # heaviest first
_RANK = {c: i for i, c in enumerate(ORDER)}


def heaviest(codes):
    codes = [c for c in codes if c is not None]
    return min(codes, key=lambda c: _RANK[c]) if codes else 0


def target_code(kind, code, opts, report_only=False):
    """The Action code of one target. kind: "verdict" | "input-error" | "internal" (wrapper.launcher)."""
    if kind == "input-error":
        return 2 if opts["on_input_error"] == "fail" else 0
    if kind != "verdict":
        return 2 if opts["on_error"] == "fail" else 0
    if report_only:
        return 0
    if code == 3:
        return 3 if opts["indeterminate"] == "fail" else 0
    return code


def raw_code(kind, code):
    if kind == "verdict":
        return code
    if kind == "input-error":
        return 2
    return None


def action_code(targets, opts, report_only=False, stopped=False, internal_errors=()):
    """targets: [{"result": {"kind", "code"}}]. stopped: MANIFEST mismatch or an invalid input."""
    if stopped:
        return 2
    codes = [target_code(t["result"]["kind"], t["result"]["code"], opts, report_only) for t in targets]
    if internal_errors and opts.get("on_error") == "fail":
        codes.append(2)
    return heaviest(codes)


def detector_code(targets, stopped=False):
    if stopped:
        return 2
    return heaviest([raw_code(t["result"]["kind"], t["result"]["code"]) for t in targets])
