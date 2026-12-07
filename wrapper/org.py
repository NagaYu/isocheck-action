"""Organisation-wide scan (paid, `mode: org`): BUSINESS-PHASE1-DESIGN.md §7, R-15; T-7.

The wrapper never fetches a repository (no clone, no fetch): the input is the list of repositories the customer's
workflow has already checked out, as paths (§7, cases A and B of the RG design; the wrapper's only network is
Polar, in the licence step).

Inputs (parse_* / read_repos_file / classify; classify is the only part that looks at the file system, and only at
names: whether a path is a directory that can be listed):
  * `repos`: one path per line, relative to the workspace (blank lines skipped). `repos-file`: a file inside the
    workspace, one path per line, blank lines and lines starting with `#` skipped. Both may be given; their entries
    are pooled. At least one entry is required (else an input error, exit 2).
  * `max-repos`: a whole number >= 1, default 100 (no source, §7).
  * Each entry is normalised (posixpath.normpath). The entries are sorted by that name (code-point order), so that
    the order of the input never matters (§7 "並びはパスの昇順"; T-7's end condition). In that order:
      - the same name given again: `duplicate` (of itself);
      - an absolute path / a path that resolves outside the workspace: `absolute-path` / `outside-workspace`;
      - not a directory: `not-a-directory`; a directory that cannot be listed: `unreadable`;
      - the same real path (symlinks resolved) as an earlier name: `duplicate` (duplicate_of the earlier name);
      - no target by the §4 rules (`targets` with none of its files there, or nothing discovered): `no-target`;
      - the rest are scanned, up to max-repos; the others `over-max-repos`. Skipped entries do not use the limit.
    One skipped repository never stops the others (T-7 task 2).
  * Two repositories to scan of which one is inside the other: an input error of the Action (exit 2, nothing runs;
    §7 "入れ子は入力の誤り"): the outer tree's discovery could read the inner checkout.

Targets per repository: the §4 rules (selection.py), the same `analyzed_at` for every repository (§4.3). An
explicit `targets` list applies to every repository; a file a repository does not have is left out of that
repository's target, and a target with none of its files there is not that repository's (§7 "ないファイルは除く").
The 20-target limit is per repository (§4.2 item 5).

build(): `isocheck.org-scan/v1`, a pure function of analyzed_at, max-repos, the scanned repositories (their names,
their targets' names, files, run index, result kind, verdict bytes) and the skipped entries. No tree, clock,
licence state or gate setting is read (I-2, I-3). Repositories by name, targets by run index, skipped entries by
(name, reason), so the same set of inputs gives the same bytes whatever their order. Report paths are relative to
out-dir: reports/org/<i>/<n>.json, i = the repository's 1-based place in name order, n = the target's run index.
Serialised like the detector's to_json (indent 2, sorted keys, ensure_ascii False, one final newline).

gate(): §7 "ゲートは単一走査と同じ" with `fail-on: finding` (each target's code as the single scan gives it, §9.4,
heaviest 2 > 1 > 3 > 0); `fail-on: none` (default, §7: an inventory, not a pull request's gate) reports only and
exits 0. A pure function of the document and the settings.
"""
import hashlib
import json
import os
import posixpath
import re

from . import exitcode
from .render import CLASSES

SCHEMA = "isocheck.org-scan/v1"
FILE_NAME = "isocheck-org.json"
REPORTS_SUBDIR = "org"                 # <out-dir>/reports/org/<i>/<n>.json
DEFAULT_MAX_REPOS = 100                # §7: no source
MAX_TARGETS_PER_REPO = 20              # §4.2 item 5 (= selection.MAX_DISCOVERED; tested)
FAIL_ON = ("none", "finding")
DEFAULT_FAIL_ON = "none"               # §7: report only
LIST_LIMIT = 20                        # the summary's S3 list: the first 20 and the count of the rest (§7)
VERDICT_KEYS = ("PASS", "INDETERMINATE", "FINDING", "NOT_APPLICABLE")
SKIP_REASONS = {
    "absolute-path": "the path is absolute; give it relative to the workspace",
    "outside-workspace": "the path resolves outside the workspace",
    "not-a-directory": "the path is not a directory (not checked out?)",
    "unreadable": "the directory could not be read",
    "duplicate": "the same repository is listed more than once; scanned once",
    "no-target": "no target by the discovery rules or the `targets` input",
    "over-max-repos": "over the `max-repos` limit; not scanned",
}


def dumps(doc):
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# ------------------------------------------------------------------------------------------------------- inputs
def repos_lines(raw):
    return [s.strip() for s in (raw or "").splitlines() if s.strip()]


def file_lines(text):
    return [s.strip() for s in (text or "").splitlines() if s.strip() and not s.strip().startswith("#")]


def parse_max_repos(raw):
    """(n, problem or None). Empty = DEFAULT_MAX_REPOS; otherwise a decimal whole number >= 1."""
    s = (raw or "").strip()
    if not s:
        return DEFAULT_MAX_REPOS, None
    if not re.fullmatch(r"[0-9]+", s) or int(s) < 1:
        return DEFAULT_MAX_REPOS, "max-repos: %r is not a whole number of 1 or more" % raw
    return int(s), None


def parse_fail_on(raw):
    s = (raw or "").strip() or DEFAULT_FAIL_ON
    if s not in FAIL_ON:
        return DEFAULT_FAIL_ON, "fail-on: %r is not one of %s (mode org)" % (raw, ", ".join(FAIL_ON))
    return s, None


def _inside(child, parent):
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


def read_repos_file(ws, raw):
    """(text, problem or None). The file must be given relative to the workspace and be a file inside it."""
    raw = (raw or "").strip()
    if os.path.isabs(raw):
        return None, "repos-file: %r must be relative to the workspace" % raw
    ws_real = os.path.realpath(ws)
    real = os.path.realpath(os.path.join(ws, raw))
    if not _inside(real, ws_real) or real == ws_real:
        return None, "repos-file: %r is outside the workspace" % raw
    if not os.path.isfile(real):
        return None, "repos-file: %r is not a file" % raw
    try:
        with open(real, "rb") as fh:
            return fh.read().decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "repos-file: %r is not UTF-8 text" % raw
    except OSError as e:
        return None, "repos-file: %r could not be read (%s)" % (raw, type(e).__name__)


def norm_name(entry):
    e = entry.replace("\\", "/")
    if os.path.isabs(entry) or e.startswith("/"):
        return entry
    return posixpath.normpath(e)


def classify(ws, entries, max_repos, has_target):
    """entries: the pooled lines of `repos` and `repos-file`, in any order. has_target(tree) -> bool (the §4 rules on
    file names only). Returns (to_scan [{"name", "tree"}] in name order, skipped [{"name", "reason", ...}],
    problems). `tree` is the absolute real path: select's own record, never written to the document."""
    ws_real = os.path.realpath(ws)
    names = sorted(norm_name(e) for e in entries)
    skipped, valid, seen_real, seen_name = [], [], {}, set()
    for name in names:
        if name in seen_name:
            skipped.append({"name": name, "reason": "duplicate", "duplicate_of": name})
            continue
        seen_name.add(name)
        if os.path.isabs(name) or name.startswith("/"):
            skipped.append({"name": name, "reason": "absolute-path"})
            continue
        real = os.path.realpath(os.path.join(ws, name))
        if not _inside(real, ws_real):
            skipped.append({"name": name, "reason": "outside-workspace"})
            continue
        if not os.path.isdir(real):
            skipped.append({"name": name, "reason": "not-a-directory"})
            continue
        if real in seen_real:
            skipped.append({"name": name, "reason": "duplicate", "duplicate_of": seen_real[real]})
            continue
        seen_real[real] = name
        try:
            os.listdir(real)
        except OSError:
            skipped.append({"name": name, "reason": "unreadable"})
            continue
        valid.append({"name": name, "tree": real})
    problems = []
    for a, ra in enumerate(valid):
        for rb in valid[a + 1:]:
            if _inside(rb["tree"], ra["tree"]) or _inside(ra["tree"], rb["tree"]):
                outer, inner = (ra, rb) if _inside(rb["tree"], ra["tree"]) else (rb, ra)
                problems.append("repos: %r is inside %r; the repositories of mode org must not be nested (the outer "
                                "tree's discovery would read the inner checkout)" % (inner["name"], outer["name"]))
    if problems:
        return [], skipped, problems
    to_scan = []
    for r in valid:
        try:
            found = has_target(r["tree"])
        except OSError:
            skipped.append({"name": r["name"], "reason": "unreadable"})
            continue
        if not found:
            skipped.append({"name": r["name"], "reason": "no-target"})
        elif len(to_scan) >= max_repos:
            skipped.append({"name": r["name"], "reason": "over-max-repos"})
        else:
            to_scan.append(r)
    return to_scan, skipped, []


def report_path(i, n):
    """reports/org/<i>/<n>.json, relative to out-dir (i: 1-based repository place in name order)."""
    return "reports/%s/%d/%d.json" % (REPORTS_SUBDIR, i, n)


# ------------------------------------------------------------------------------------------------------- build
def _target(t, i):
    v = t.get("verdict")
    data = t.get("report")
    kind = (t.get("result") or {}).get("kind")
    out = {"name": t["name"], "files": list(t["files"]),
           "report_path": report_path(i, t["n"]) if data is not None else None,
           "report_sha256": hashlib.sha256(data).hexdigest() if data is not None else None,
           "exit_code": exitcode.raw_code(kind, (t.get("result") or {}).get("code")),
           "class_verdicts": dict(v.get("class_verdicts") or {}) if v else None,
           "overall": v.get("overall") if v else None}
    if not v:
        out["error"] = kind if kind in ("input-error", "internal") else "internal"
    return out


def build(analyzed_at, max_repos, repos, skipped):
    """repos: [{"name", "targets": [{"n", "name", "files", "result": {"kind", "code"}, "verdict", "report"}],
    "skipped_targets": [{"name", "files", "reason"}]}] in any order. skipped: classify()'s list, in any order."""
    out_repos = []
    verdicts = []                      # (repo name, verdict) for the rollup
    for i, r in enumerate(sorted(repos, key=lambda x: x["name"]), 1):
        ts = sorted(r["targets"], key=lambda t: t["n"])
        entries = [_target(t, i) for t in ts]
        codes = [e["exit_code"] for e in entries if e["exit_code"] is not None]
        out_repos.append({
            "name": r["name"], "targets": entries,
            "worst_exit_code": exitcode.heaviest(codes) if codes else None,
            "skipped_targets": sorted(({"name": s["name"], "files": list(s["files"]), "reason": s["reason"]}
                                       for s in r.get("skipped_targets") or []),
                                      key=lambda s: (s["name"], s["reason"]))})
        verdicts += [(r["name"], t["verdict"]) for t in ts if t.get("verdict")]
    sk = sorted(({k: v for k, v in s.items()} for s in skipped),
                key=lambda s: (s["name"], s["reason"], s.get("duplicate_of") or ""))
    for s in sk:
        s["detail"] = SKIP_REASONS[s["reason"]]

    class_counts = {c: {k: 0 for k in VERDICT_KEYS} for c in CLASSES}
    repos_with = {c: set() for c in CLASSES}
    comp, snaps, stale, s3 = 0, {}, 0, 0
    for repo, v in verdicts:
        cv = v.get("class_verdicts") or {}
        for c in CLASSES:
            val = cv.get(c)
            if val is None:
                continue
            class_counts[c][str(val)] = class_counts[c].get(str(val), 0) + 1
            if val == "FINDING":
                repos_with[c].add(repo)
        s3 += cv.get("S3") == "FINDING"
        comp += sum(1 for f in v.get("findings") or [] if isinstance(f, dict)
                    and isinstance(f.get("composition_regression"), dict))
        used = [s for s in v.get("snapshots_used") or [] if isinstance(s, dict)]
        for vendor in sorted({str(s.get("vendor")) for s in used}):
            snaps[vendor] = snaps.get(vendor, 0) + 1
        stale += any(s.get("stale") is True for s in used)
    all_t = [e for r in out_repos for e in r["targets"]]
    snapshot_bound = dict(snaps)
    snapshot_bound["stale"] = stale
    return {
        "schema": SCHEMA,
        "analyzed_at": analyzed_at,
        "limits": {"max_repos": max_repos, "max_targets_per_repo": MAX_TARGETS_PER_REPO},
        "repos": out_repos,
        "skipped": sk,
        "rollup": {
            "repos_scanned": len(out_repos),
            "repos_skipped": len(sk),
            "targets": len(all_t),
            "targets_with_verdict": sum(1 for e in all_t if "error" not in e),
            "targets_input_error": sum(1 for e in all_t if e.get("error") == "input-error"),
            "targets_no_verdict": sum(1 for e in all_t if e.get("error") == "internal"),
            "targets_with_s3_finding": s3,
            "class_counts": class_counts,
            "repos_with_finding": {c: len(repos_with[c]) for c in CLASSES},
            "composition_regressions": comp,
            "snapshot_bound_targets": snapshot_bound,
        },
    }


def render(analyzed_at, max_repos, repos, skipped):
    return dumps(build(analyzed_at, max_repos, repos, skipped)).encode("utf-8")


def s3_findings(doc):
    """[(repo name, target name)] with S3 FINDING, in document order (repositories by name, targets by run)."""
    return [(r["name"], t["name"]) for r in doc["repos"] for t in r["targets"]
            if (t.get("class_verdicts") or {}).get("S3") == "FINDING"]


# ------------------------------------------------------------------------------------------------------- gate
def gate(doc, fail_on="none", opts=None):
    """{"result": "pass" | "fail", "code": n, "fails": [...], "warnings": [...]}.

    finding: each target's Action code by §9.4 (exitcode.target_code with opts: indeterminate, on_input_error,
    on_error), heaviest 2 > 1 > 3 > 0; "fail" when that is not 0. none (default): code 0, everything that would
    have failed is listed as a warning."""
    opts = dict({"indeterminate": "warn", "on_input_error": "fail", "on_error": "warn"}, **(opts or {}))
    codes, fails, warns = [], [], []
    for r in doc["repos"]:
        for t in r["targets"]:
            kind = t.get("error") or "verdict"
            code = exitcode.target_code(kind, t["exit_code"], opts)
            what = {"input-error": "input error", "internal": "no verdict (internal error)"}.get(kind)
            if what is None:
                if t["exit_code"] == 1:
                    what = "FINDING at or above fail-severity"
                elif t["exit_code"] == 3:
                    what = "INDETERMINATE only"
            if what is None:
                continue
            line = "%s / %s: %s" % (r["name"], t["name"], what)
            if fail_on == "finding" and code != 0:
                codes.append(code)
                fails.append(line)
            else:
                warns.append(line)
    code = exitcode.heaviest(codes) if fail_on == "finding" else 0
    return {"result": "fail" if code else "pass", "code": code, "fails": fails, "warnings": warns}
