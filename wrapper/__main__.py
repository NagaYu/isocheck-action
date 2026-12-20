"""Entry point of the wrapper (the Action's own code; the detector is never imported here).

    <python> -E -s -B -X utf8 -m wrapper licence-prep --work DIR
    <python> -E -s -B -X utf8 -m wrapper licence      --work DIR
    <python> -E -s -B -X utf8 -m wrapper scan         --work DIR --tier free|paid
    <python> -E -s -B -X utf8 -m wrapper cleanup      --work DIR

run from the action directory (action.yml), in that order; DIR is the run's work directory (made by action.yml's
`init` step under RUNNER_TEMP). BUSINESS-PHASE1-DESIGN.md §2.1 (① licence, ② select, ③ detect, ④ render), §9.

① licence (T-5 wiring of the T-4 modules): one verification per run, whatever the mode (§9.1). `licence-prep` gives
the cache key (a hash) for actions/cache; `licence` writes DIR/licence.json (isocheck.licence-state/v1, §2.1) and the
step outputs `tier` (free | paid) and `cache-save`. The licence key (IC_LICENCE_KEY) is in the environment of these
two steps only. The modules that reach the network (licence, licence_config -> polar) are imported inside them only,
so the scan step's process never loads a network module (RG J-85). A pull request from a fork (§9.3: GitHub passes it
no secrets) is free: the key is treated as empty. While the build's identifiers are unset ([UNSET: T-11]) every run is
FREE_UNCONFIGURED, whatever the key. Internal errors of these steps are recorded in DIR/errors.json with the exception
type only (never its message), and the steps exit 0; a failure with a key on a configured build fails open
(PAID_UNVERIFIED / action_side, as RepoGrant), a failure on an unconfigured build stays FREE_UNCONFIGURED.

scan: ② select, ③ detect (one process per target), ④ render. `--tier` is the licence step's `tier` output and is
checked against DIR/licence.json (RG J-38): when they disagree, or licence.json is missing or unreadable, the run is
free. The verdict JSON never holds any licence information (I-2).
  * paid + `mode: scan`: the free scan plus SARIF 2.1.0 (<out-dir>/isocheck.sarif) and JUnit XML (<out-dir>/junit.xml)
    (T-3; §5.2, §8);
  * free + `mode: scan`: the free scan; the exit code means what it means without a licence (§9.3);
  * `mode: diff` / `org` in the free tier (§9.3): a report-only scan of the head working tree (diff: `head-path`, else
    `path`) / of the working tree (org): exit 0, input errors still 2;
  * paid + `mode: diff` (T-6, §6): the base and head trees (`base-path`, `head-path`; siblings, never nested) are
    selected and scanned side by side with the same analyzed_at and snapshots, targets paired by name
    (wrapper/diff.py), and <out-dir>/isocheck-diff.json (isocheck.diff/v1) written with the head's SARIF (with
    baselineState) and JUnit. The exit code is the diff gate's (§6.6): 0 pass, 1 the gate was hit, 2 an input error
    (of the Action's inputs, or of a head target with `on-input-error: fail`; a base target's input error is a
    warning only);
  * paid + `mode: org` (T-7, §7): the checked-out repositories listed in `repos` / `repos-file` (never fetched) are
    each selected by the §4 rules and scanned with the same analyzed_at (wrapper/org.py); <out-dir>/isocheck-org.json
    (isocheck.org-scan/v1) is written. A repository that is not a directory, cannot be read or has no target is
    recorded and the others go on; nested repositories are an input error (2). The exit code is the org gate's:
    `fail-on: none` (default, report only) 0; `fail-on: finding` the single scan's rule over every target (§9.4);
  * `on-licence-loss: fail` and the licence was lost (FREE_INVALID, FREE_EXPIRED): at least exit 1, in any mode.

Inputs come from IC_* environment variables set by action.yml (the scan step never gets the key: IC_LICENCE_KEY_GIVEN
is only "true" / "false"). GITHUB_WORKSPACE, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY and RUNNER_TEMP are used as documented
by GitHub. The scan step's one clock read is the default of `analyzed-at` (§4.3: the UTC date when the wrapper starts).

Files written: <out-dir>/reports/<n>.json, the verdict JSON of target n (1-based, in the order the targets ran),
byte for byte as the detector printed it (I-1); in the paid scan <out-dir>/isocheck.sarif and <out-dir>/junit.xml;
in the paid diff also <out-dir>/reports/base/<n>.json (the base tree's verdicts; reports/<n>.json are the head's)
and <out-dir>/isocheck-diff.json; in the paid org <out-dir>/reports/org/<i>/<n>.json (repository i in name order,
target n) and <out-dir>/isocheck-org.json. Earlier runs' reports/<digits>.json, reports/base/<digits>.json,
reports/org/<digits>/<digits>.json, isocheck.sarif, junit.xml, isocheck-diff.json and isocheck-org.json are removed
first; nothing else in out-dir is touched.

Action fix (ACTION-AUDIT.md, 2026-12-20):
  * A-5: `path`, `head-path` and `base-path` must be inside the workspace (relative, or absolute inside it; their
    real path, symlinks followed, is checked); `out-dir` inside the workspace or RUNNER_TEMP. Otherwise an input
    error (2).
  * A-3: files are written through a temporary file created exclusively next to them (never an existing name, so a
    planted symlink is not followed) and then renamed. A symlink named reports/, reports/base/, reports/org/ or
    reports/org/<i>/ in out-dir is removed (the link only) and replaced by a directory.
  * A-2: the detector's stderr is printed line by line through gh.log_line (no workflow command can start in it).
  * L-1: a licence key that is not 1-128 characters of [A-Za-z0-9_-] (the shape of a Polar licence key; IsoCheck's
    keys are 36) is FREE_INVALID without any request or cache (KEY_SHAPE).
"""
import argparse
import json
import os
import posixpath
import re
import shutil
import sys
import tempfile
import traceback
from datetime import date, datetime, timezone

# The licence modules `licence` and `licence_config` (-> `polar`: socket, ssl, http.client) are imported inside the
# licence-prep and licence steps only (RG J-85). licence_state reads no network and no clock.
from . import (diff, diff_render, exitcode, gh, junit, launcher, licence_state, org, org_render, render, sarif,
               selection, vendor_check)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR = os.path.join(HERE, "vendor")
LICENCE = licence_state.FILENAME          # DIR/licence.json
ERRORS = "errors.json"                     # DIR/errors.json: internal errors of the licence steps
KEY_ENV = "IC_LICENCE_KEY"                 # in the licence-prep and licence steps' environment only
LICENCE_CACHE_DIRNAME = "isocheck-licence-cache"   # = licence.CACHE_DIRNAME (tested); cleanup does not import licence
WORK_PREFIX = "isocheck."                  # action.yml: mktemp -d "$RUNNER_TEMP/isocheck.XXXXXXXX"
LOST_STATES = ("FREE_INVALID", "FREE_EXPIRED")   # §9.3: the licence was lost (FP / RG LOST_STATES)
PAID_FILES = (sarif.FILE_NAME, junit.FILE_NAME, diff.FILE_NAME, org.FILE_NAME)
BASE_REPORTS = "base"                      # <out-dir>/reports/base/<n>.json: the diff's base verdicts
TIERS = ("free", "paid")
REPORTS_DIR = "reports"
OUT_DIR_DEFAULT = "isocheck-out"
_REPORT_NAME = re.compile(r"^[0-9]+\.json$")
_DIGITS = re.compile(r"^[0-9]+$")
_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
# L-1 (ACTION-AUDIT.md): the shape a licence key must have before anything is sent. Polar's keys are an upper-case
# UUID, with an optional prefix and '-' (IsoCheck's benefit has no prefix: 36 characters, BUSINESS-PHASE2-10.md
# §1.1). A key of any other shape cannot be valid, and a request with it could get a refusal other than the
# documented 404 (which the adapter takes as fail-open, design §9.1). DEVELOPMENT.md M1 says to keep this in step
# with the benefit's key settings.
KEY_SHAPE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")

CHOICES = {
    "mode": ("scan", "diff", "org"),
    "fail_severity": ("Critical", "High", "Medium", "Low"),
    "indeterminate": ("warn", "fail"),
    "on_input_error": ("fail", "warn"),
    "on_error": ("warn", "fail"),
    "on_licence_loss": ("free", "fail"),
}
DEFAULTS = {"mode": "scan", "fail_severity": "High", "indeterminate": "warn", "on_input_error": "fail",
            "on_error": "warn", "on_licence_loss": "free"}
ENV = {"mode": "IC_MODE", "path": "IC_PATH", "targets": "IC_TARGETS", "fail_severity": "IC_FAIL_SEVERITY",
       "indeterminate": "IC_INDETERMINATE", "analyzed_at": "IC_ANALYZED_AT", "out_dir": "IC_OUT_DIR",
       "head_path": "IC_HEAD_PATH", "on_input_error": "IC_ON_INPUT_ERROR", "on_error": "IC_ON_ERROR",
       "on_licence_loss": "IC_ON_LICENCE_LOSS", "licence_key_given": "IC_LICENCE_KEY_GIVEN",
       "base_path": "IC_BASE_PATH", "fail_on": "IC_FAIL_ON", "fail_on_claim_withdrawn": "IC_FAIL_ON_CLAIM_WITHDRAWN",
       "fail_on_claim_added": "IC_FAIL_ON_CLAIM_ADDED", "repos": "IC_REPOS", "repos_file": "IC_REPOS_FILE",
       "max_repos": "IC_MAX_REPOS"}
# The diff's own options (§6.6) are checked only when the paid diff runs: the free tier ignores them (action.yml).
DIFF_CHOICES = {"fail_on": diff.FAIL_ON, "fail_on_claim_withdrawn": ("false", "true"),
                "fail_on_claim_added": ("false", "true")}
DIFF_DEFAULTS = {"fail_on": "loosening", "fail_on_claim_withdrawn": "false", "fail_on_claim_added": "false"}


def utc_today():
    return datetime.now(timezone.utc).date().isoformat()


def read_inputs(env, clock=utc_today):
    """(opts, problems). Option values are matched exactly (the detector's --fail-severity is case-sensitive)."""
    raw = {k: (env.get(v) or "") for k, v in ENV.items()}
    opts, problems = {}, []
    for k, choices in CHOICES.items():
        val = raw[k].strip() or DEFAULTS[k]
        if val not in choices:
            problems.append("%s: %r is not one of %s" % (k.replace("_", "-"), val, ", ".join(choices)))
            val = DEFAULTS[k]
        opts[k] = val
    at = raw["analyzed_at"].strip()
    if at:
        ok = bool(_DATE.match(at))
        if ok:
            try:
                date.fromisoformat(at)
            except ValueError:
                ok = False
        if not ok:
            problems.append("analyzed-at: %r is not a date YYYY-MM-DD" % at)
    opts["analyzed_at"] = at or clock()
    opts["path"] = raw["path"].strip()
    opts["head_path"] = raw["head_path"].strip()
    opts["base_path"] = raw["base_path"].strip()
    opts["fail_on"] = raw["fail_on"].strip()
    opts["fail_on_claim_withdrawn"] = raw["fail_on_claim_withdrawn"].strip()
    opts["fail_on_claim_added"] = raw["fail_on_claim_added"].strip()
    opts["out_dir"] = raw["out_dir"].strip()
    opts["targets"] = raw["targets"]
    opts["repos"] = raw["repos"]
    opts["repos_file"] = raw["repos_file"].strip()
    opts["max_repos"] = raw["max_repos"].strip()
    opts["licence_key_given"] = raw["licence_key_given"].strip() == "true"
    return opts, problems


def _under(ws, raw):
    if not raw:
        return ws
    return os.path.normpath(raw if os.path.isabs(raw) else os.path.join(ws, raw))


def _inside_real(p, roots):
    """True when the real path of p (symlinks followed) is one of roots' real paths or inside one (A-3, A-5)."""
    rp = os.path.normcase(os.path.realpath(p))
    for r in roots:
        rr = os.path.normcase(os.path.realpath(r))
        if rp == rr or rp.startswith(rr.rstrip(os.sep) + os.sep):
            return True
    return False


def _in_workspace(ws, raw, name, problems):
    """A-5: the path of input `name` (path, head-path, base-path), or None with a problem when it is outside."""
    p = _under(ws, raw)
    if not _inside_real(p, [ws]):
        problems.append("%s: %r is outside the workspace (give a path inside it)" % (name, raw))
        return None
    return p


def _tree_rel(ws, tree):
    try:
        if os.path.commonpath([ws, tree]) != ws:
            return None
    except ValueError:
        return None
    rel = os.path.relpath(tree, ws).replace(os.sep, "/")
    return "" if rel == "." else rel


def _remove_file(p):
    if os.path.isfile(p) and not os.path.islink(p):
        os.remove(p)


def _real_dir(d):
    """A-3: d as a directory of its own. A symlink at d (for example planted in an out-dir inside the workspace) is
    removed, the link only, so that nothing is written where it points."""
    if os.path.islink(d):
        os.remove(d)
    os.makedirs(d, exist_ok=True)
    if os.path.islink(d) or not os.path.isdir(d):
        raise OSError("not a directory: %s" % d)
    return d


def _prepare_out(out_dir, with_base=False):
    os.makedirs(out_dir, exist_ok=True)
    rd = _real_dir(os.path.join(out_dir, REPORTS_DIR))
    bd = os.path.join(rd, BASE_REPORTS)
    od = os.path.join(rd, org.REPORTS_SUBDIR)
    for d in (bd, od):
        if os.path.islink(d):
            os.remove(d)
    if os.path.isdir(od):
        for n in os.listdir(od):
            if _DIGITS.match(n) and os.path.islink(os.path.join(od, n)):
                os.remove(os.path.join(od, n))
    dirs = [rd, bd]
    if os.path.isdir(od) and not os.path.islink(od):
        dirs += [os.path.join(od, n) for n in sorted(os.listdir(od)) if _DIGITS.match(n)]
    for d in dirs:
        if os.path.isdir(d) and not os.path.islink(d):
            for name in os.listdir(d):
                if _REPORT_NAME.match(name):
                    _remove_file(os.path.join(d, name))
            if d not in (rd, bd) and not os.listdir(d):
                os.rmdir(d)
    for name in PAID_FILES:   # a paid run's files never outlive it into a free run (§5.2)
        _remove_file(os.path.join(out_dir, name))
    if with_base:
        _real_dir(bd)
    return rd


def _write_bytes(p, data):
    """A-3: the temporary file is created exclusively (a new random name, O_EXCL), so an existing name, and a
    symlink planted under it, is never opened; the rename then replaces the name itself, never a link's target."""
    d, base = os.path.split(os.path.abspath(p))
    fd, tmp = tempfile.mkstemp(prefix="." + base + ".", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return os.path.abspath(p)


def _write_report(rd, n, data):
    return _write_bytes(os.path.join(rd, "%d.json" % n), data)


def fork_head(env):
    """The head repository of a pull request from another repository (a fork), else None (§9.3). Any event that
    carries a pull request counts (pull_request, pull_request_target, ...): a fork's pull request is free."""
    head = (env.get("IC_PR_HEAD_REPO") or "").strip()
    if head and head != (env.get("IC_REPOSITORY") or "").strip():
        return head
    return None


def new_run(opts, tier="free", lic=None, licence_notes=(), fork=None):
    mode = opts.get("mode", "scan")
    lost = tier == "free" and lic is not None and lic["state"] in LOST_STATES
    diff_on = mode == "diff" and tier == "paid"   # T-6: the paid tier's diff is the real one
    org_on = mode == "org" and tier == "paid"     # T-7: the paid tier's org is the real one
    return {"tier": tier, "licence": lic, "licence_state": lic["state"] if lic else "",
            "licence_notes": list(licence_notes), "fork": fork,
            "licence_key_given": opts.get("licence_key_given"), "on_licence_loss": opts.get("on_licence_loss"),
            "licence_lost": lost, "licence_loss_fails": lost and opts.get("on_licence_loss") == "fail",
            "mode": mode, "report_only": mode != "scan" and not diff_on and not org_on,
            "report_only_reason": None if (mode == "scan" or diff_on or org_on) else "free",
            "diff_on": diff_on, "base": None, "diff": None,
            "org_on": org_on, "org": None, "org_repos": [], "org_skipped": [], "org_targets": [], "max_repos": None,
            "paid_outputs": {},
            "tree": None, "tree_rel": None, "out_dir": None, "selection": "targets" if (opts.get("targets") or "").strip()
            else "discovery", "analyzed_at": opts.get("analyzed_at"), "fail_severity": opts.get("fail_severity"),
            "indeterminate": opts.get("indeterminate"), "on_input_error": opts.get("on_input_error"),
            "on_error": opts.get("on_error"), "targets": [], "skipped": [], "config_errors": [],
            "manifest_problems": [], "internal_errors": [], "exit": 0, "detector_exit": 0}


def _run_target(run, rd, name, files, kind, python, env, side=None):
    """side: the tree being scanned, {"tree", "targets", "skipped", "label"}; None = the run itself (scan, and the
    diff's head). The diff's base side is run["base"]."""
    side = run if side is None else side
    label = side.get("label") or ""
    n = len(side["targets"]) + 1
    res = launcher.run(VENDOR, side["tree"], files, run["analyzed_at"], run["fail_severity"], python=python,
                       environ=env)
    t = {"n": n, "name": name, "files": list(files), "kind": kind,
         "result": {"kind": res["kind"], "code": res["code"], "message": res.get("message")},
         "verdict": res["verdict"], "report_path": None,
         "report": res["stdout"] if res["kind"] == "verdict" else None}
    if res["kind"] == "verdict":
        t["report_path"] = _write_report(rd, n, res["stdout"])
    else:   # A-2: no line of the detector's stderr can be read by the runner as a workflow command
        gh.command("group", "IsoCheck %starget %d detector stderr" % (label + " " if label else "", n))
        sys.stdout.write("".join(gh.log_line(line) + "\n" for line in (res.get("stderr") or "").splitlines()))
        gh.command("endgroup", "")
        if res["kind"] == "internal":
            run["internal_errors"].append("%starget %d (%s): %s" % (label + " " if label else "", n, name,
                                                                    res.get("message")))
    side["targets"].append(t)
    return t


def _exists(tree, f):
    return selection.exists_exact(tree, posixpath.normpath(f.replace("\\", "/")))


def _diff_files(tree, other, files):
    """§6.2: the files of an explicit target in one tree of the diff. A file missing from this tree but present in
    the other is left out (files_change records it); a file missing from both is kept (the detector's input error,
    as in a scan). None: no file of the target is in this tree and some are in the other (target-added /
    -removed)."""
    here = [f for f in files if _exists(tree, f)]
    there = [f for f in files if _exists(other, f)]
    if not here and there:
        return None
    return [f for f in files if f in here or f not in there]


def _select_and_run(run, rd, explicit, python, env, side=None, other_tree=None):
    """② select and ③ detect for one tree (the scan's tree, or one side of the diff)."""
    side = run if side is None else side
    if explicit is not None:
        for t in explicit:   # the 20-per-tree limit covers `targets` too (owner's decision, T-3 session)
            files = t["files"] if other_tree is None else _diff_files(side["tree"], other_tree, t["files"])
            if files is None:
                continue
            if len(side["targets"]) >= selection.MAX_DISCOVERED:
                side["skipped"].append({"name": t["name"], "files": t["files"], "reason": "over-limit",
                                        "detail": "over the limit of %d targets per tree" % selection.MAX_DISCOVERED})
                continue
            _run_target(run, rd, t["name"], files, "targets", python, env, side)
        return
    devs = selection.discover_devcontainers(side["tree"])
    for d in devs:
        if len(side["targets"]) >= selection.MAX_DISCOVERED:
            side["skipped"].append({"name": d["name"], "files": d["files"], "reason": "over-limit",
                                    "detail": "over the limit of %d discovered targets" % selection.MAX_DISCOVERED})
            continue
        _run_target(run, rd, d["name"], d["files"], "devcontainer", python, env, side)
    comp = selection.discover_compose(side["tree"])
    if comp:
        covered = selection.compose_is_covered(
            comp["files"], [(t["name"], t["verdict"]) for t in side["targets"] if t["kind"] == "devcontainer"])
        if covered is not None:
            side["skipped"].append({"name": comp["name"], "files": comp["files"], "reason": "duplicate",
                                    "detail": "already composed by the devcontainer target %s" % covered})
        elif len(side["targets"]) >= selection.MAX_DISCOVERED:
            side["skipped"].append({"name": comp["name"], "files": comp["files"], "reason": "over-limit",
                                    "detail": "over the limit of %d discovered targets" % selection.MAX_DISCOVERED})
        else:
            _run_target(run, rd, comp["name"], comp["files"], "compose", python, env, side)


def _diff_inputs(run, opts, ws, problems):
    """The paid diff's base tree and options (§6.2, §6.6). Problems are input errors (exit 2)."""
    for k, choices in DIFF_CHOICES.items():
        val = opts[k] or DIFF_DEFAULTS[k]
        if val not in choices:
            problems.append("%s: %r is not one of %s" % (k.replace("_", "-"), val, ", ".join(choices)))
            val = DIFF_DEFAULTS[k]
        run[k] = val
    if not opts["base_path"]:
        problems.append("base-path: required for mode diff (the base checkout)")
        return
    base = _in_workspace(ws, opts["base_path"], "base-path", problems)
    if base is None:
        return
    if not os.path.isdir(base):
        problems.append("base-path: %r is not a directory" % (opts["base_path"],))
        return
    run["base"] = {"tree": base, "tree_rel": _tree_rel(ws, base), "targets": [], "skipped": [], "label": "base"}
    head = run["tree"]
    if head and os.path.isdir(head):
        rb, rh = os.path.realpath(base), os.path.realpath(head)
        if rb == rh:
            problems.append("base-path and head-path are the same directory")
        elif os.path.commonpath([rb, rh]) in (rb, rh):
            problems.append("base-path and head-path are nested (one contains the other); check them out side by "
                            "side, for example base/ and head/")


def _org_has_target(explicit):
    def has(tree):
        if explicit is not None:
            return any(_exists(tree, f) for t in explicit for f in t["files"])
        return bool(selection.discover_devcontainers(tree)) or bool(selection.discover_compose(tree))
    return has


def _org_inputs(run, opts, ws, explicit, problems):
    """The paid org's repositories and options (§7). Problems are input errors (exit 2); a repository that cannot be
    scanned is recorded in run["org_skipped"], not a problem."""
    run["fail_on"], p = org.parse_fail_on(opts["fail_on"])
    if p:
        problems.append(p)
    run["max_repos"], p = org.parse_max_repos(opts["max_repos"])
    if p:
        problems.append(p)
    entries = org.repos_lines(opts["repos"])
    if opts["repos_file"]:
        text, p = org.read_repos_file(ws, opts["repos_file"])
        if p:
            problems.append(p)
            return
        entries += org.file_lines(text)
    if not entries:
        if not opts["repos_file"]:
            problems.append("repos: required for mode org (or repos-file): the checked-out repository paths")
        else:
            problems.append("repos-file: %r lists no repository" % opts["repos_file"])
        return
    if problems:
        return
    to_scan, skipped, nested = org.classify(ws, entries, run["max_repos"], _org_has_target(explicit))
    problems.extend(nested)
    run["org_repos"], run["org_skipped"] = to_scan, skipped


def _run_org(run, rd, explicit, python, env):
    """③ for each repository in name order: its targets by §4 (an explicit list keeps only the files the repository
    has), the same analyzed_at, the reports in reports/org/<i>/<n>.json."""
    for i, r in enumerate(run["org_repos"], 1):
        side = {"tree": r["tree"], "tree_rel": None, "targets": [], "skipped": [], "label": "repo %s" % r["name"]}
        mine = None
        if explicit is not None:
            mine = []
            for t in explicit:
                files = [f for f in t["files"] if _exists(r["tree"], f)]
                if files:
                    mine.append({"name": t["name"], "files": files})
        d = os.path.join(rd, org.REPORTS_SUBDIR, str(i))
        os.makedirs(d, exist_ok=True)
        _select_and_run(run, d, mine, python, env, side=side)
        for t in side["targets"]:
            t["repo"] = r["name"]
        r["targets"], r["skipped_targets"] = side["targets"], [
            {"name": s["name"], "files": s["files"], "reason": s["reason"]} for s in side["skipped"]]
        run["org_targets"].extend(side["targets"])
    run["targets"] = list(run["org_targets"])   # outputs (counts, report-paths, exit-code) cover every repository


def scan(env, clock=utc_today, python=None, tier="free", lic=None, licence_notes=()):
    """Runs the scan in the given tier. lic: the licence-state document (None: no licence step ran, as in the unit
    tests of T-2 / T-3; such a run is free). Returns (exit code, run record)."""
    if tier not in TIERS or lic is None or licence_state.mode(lic) != tier:
        tier = "free"
    opts, problems = read_inputs(env, clock)
    run = new_run(opts, tier, lic, licence_notes, fork_head(env))

    problems_m = vendor_check.check(VENDOR)
    if problems_m:
        run["manifest_problems"] = problems_m
        return _finish(run, stopped=True)

    ws = env.get("GITHUB_WORKSPACE") or ""
    if not ws or not os.path.isdir(ws):
        problems.append("GITHUB_WORKSPACE is not set or not a directory")
    else:
        ws = os.path.abspath(ws)
        tree_raw = opts["head_path"] if (opts["mode"] == "diff" and opts["head_path"]) else opts["path"]
        tree_name = "head-path" if (opts["mode"] == "diff" and opts["head_path"]) else "path"
        tree = _in_workspace(ws, tree_raw, tree_name, problems)
        if tree is not None and not os.path.isdir(tree):
            problems.append("%s: %r is not a directory" % (tree_name, tree_raw))
        run["tree"], run["tree_rel"] = tree, _tree_rel(ws, tree) if tree is not None else None
        if run["diff_on"]:
            _diff_inputs(run, opts, ws, problems)
        try:
            out = _under(ws, opts["out_dir"]) if opts["out_dir"] else os.path.join(
                env.get("RUNNER_TEMP") or "", OUT_DIR_DEFAULT)
            if not opts["out_dir"] and not env.get("RUNNER_TEMP"):
                raise OSError("RUNNER_TEMP is not set")
            if opts["out_dir"] and not _inside_real(out, [ws] + ([env["RUNNER_TEMP"]] if env.get("RUNNER_TEMP")
                                                                 else [])):
                raise OSError("%r is outside the workspace and RUNNER_TEMP" % (opts["out_dir"],))
            run["out_dir"] = out
        except OSError as e:
            problems.append("out-dir: %s" % e)
    explicit = None
    if (opts["targets"] or "").strip():
        try:
            explicit = selection.parse_targets(opts["targets"])
        except selection.TargetsError as e:
            problems.extend(e.args[0])
    if run["org_on"] and ws and os.path.isdir(ws) and not problems:
        _org_inputs(run, opts, ws, explicit, problems)
    if problems:
        run["config_errors"] = problems
        return _finish(run, stopped=True)
    try:
        rd = _prepare_out(run["out_dir"], with_base=run["diff_on"])
    except OSError as e:
        run["config_errors"] = ["out-dir: cannot be used (%s)" % type(e).__name__]
        return _finish(run, stopped=True)

    if run["report_only_reason"] == "free":
        gh.warning("mode: %s is a paid feature; the free tier runs a report-only scan of the %s "
                   "(BUSINESS-PHASE1-DESIGN.md §9.3)"
                   % (opts["mode"], "head working tree" if opts["mode"] == "diff" else "working tree"),
                   title="IsoCheck")

    if run["org_on"]:
        _run_org(run, rd, explicit, python, env)
    elif run["diff_on"]:   # §6.1: the same analyzed_at, the same bundled snapshots, base first then head
        _select_and_run(run, os.path.join(rd, BASE_REPORTS), explicit, python, env, side=run["base"],
                        other_tree=run["tree"])
        _select_and_run(run, rd, explicit, python, env, other_tree=run["base"]["tree"])
    else:
        _select_and_run(run, rd, explicit, python, env)
    return _finish(run)


def _write_paid(run):
    """Paid tier, `mode: scan`: SARIF 2.1.0 and JUnit XML from the run's verdicts (T-3; pure conversions, I-3)."""
    outs = {}
    for key, mod in (("sarif-path", sarif), ("junit-path", junit)):
        try:
            outs[key] = _write_bytes(os.path.join(run["out_dir"], mod.FILE_NAME),
                                     mod.render(run["targets"], run["tree"], run["tree_rel"] or ""))
        except (OSError, ValueError) as e:
            run["internal_errors"].append("%s could not be written to out-dir (%s)" % (mod.FILE_NAME,
                                                                                      type(e).__name__))
    return outs


def _pairs(run):
    """(name, base side or None, head side or None), one per target name of either tree (§6.2)."""
    base = {t["name"]: t for t in run["base"]["targets"]}
    head = {t["name"]: t for t in run["targets"]}
    return [(n, base.get(n), head.get(n)) for n in sorted(set(base) | set(head))]


def _write_diff(run):
    """Paid `mode: diff`: isocheck-diff.json, the gate, and the head's SARIF (with baselineState) and JUnit."""
    outs = {}
    try:
        data = diff.render(_pairs(run), run["analyzed_at"])
        doc = json.loads(data.decode("utf-8"))
        outs["diff-path"] = _write_bytes(os.path.join(run["out_dir"], diff.FILE_NAME), data)
        run["diff"] = doc
        run["gate"] = diff.gate(doc, run["fail_on"], run["fail_severity"], run["fail_on_claim_withdrawn"] == "true",
                                run["indeterminate"], run["fail_on_claim_added"] == "true")
    except (OSError, ValueError) as e:
        run["internal_errors"].append("%s could not be written to out-dir (%s)" % (diff.FILE_NAME, type(e).__name__))
    baseline = {t["name"]: {"verdict": t["verdict"]} for t in run["base"]["targets"]}
    for key, fn in (("sarif-path", lambda: sarif.render(run["targets"], run["tree"], run["tree_rel"] or "",
                                                        baseline=baseline)),
                    ("junit-path", lambda: junit.render(run["targets"], run["tree"], run["tree_rel"] or ""))):
        name = sarif.FILE_NAME if key == "sarif-path" else junit.FILE_NAME
        try:
            outs[key] = _write_bytes(os.path.join(run["out_dir"], name), fn())
        except (OSError, ValueError) as e:
            run["internal_errors"].append("%s could not be written to out-dir (%s)" % (name, type(e).__name__))
    return outs


def _write_org(run):
    """Paid `mode: org`: isocheck-org.json (pure, org.build) and the gate (org.gate)."""
    outs = {}
    try:
        data = org.render(run["analyzed_at"], run["max_repos"], run["org_repos"], run["org_skipped"])
        doc = json.loads(data.decode("utf-8"))
        outs["org-path"] = _write_bytes(os.path.join(run["out_dir"], org.FILE_NAME), data)
        run["org"] = doc
        run["gate"] = org.gate(doc, run["fail_on"], {k: run[k] or DEFAULTS[k] for k in
                                                      ("indeterminate", "on_input_error", "on_error")})
    except (OSError, ValueError) as e:
        run["internal_errors"].append("%s could not be written to out-dir (%s)" % (org.FILE_NAME, type(e).__name__))
    return outs


def _org_exit(run, opts):
    """§7: the org gate's code (0 with fail-on none); an internal error counts only with on-error: fail."""
    codes = [(run.get("gate") or {}).get("code", 0)]
    if run["internal_errors"] and opts.get("on_error") == "fail":
        codes.append(2)
    return exitcode.heaviest(codes)


def _diff_exit(run, opts):
    """§6.6: 0 pass, 1 the gate was hit, 2 an input error. Head targets: input errors by `on-input-error`,
    no verdict by `on-error`. Base targets: an input error is a warning only (the pull request did not bring it)."""
    codes = [exitcode.target_code(t["result"]["kind"], t["result"]["code"], opts, report_only=True)
             for t in run["targets"]]
    base_opts = dict(opts, on_input_error="warn")
    codes += [exitcode.target_code(t["result"]["kind"], t["result"]["code"], base_opts, report_only=True)
              for t in run["base"]["targets"]]
    if run["internal_errors"] and opts.get("on_error") == "fail":
        codes.append(2)
    if (run.get("gate") or {}).get("result") == "fail":
        codes.append(1)
    return exitcode.heaviest(codes)


def _finish(run, stopped=False):
    if run["tier"] == "paid" and run["mode"] == "scan" and not stopped:
        run["paid_outputs"] = _write_paid(run)
    if run["diff_on"] and not stopped:
        run["paid_outputs"] = _write_diff(run)
    if run["org_on"] and not stopped:
        run["paid_outputs"] = _write_org(run)
    opts = {k: run[k] or DEFAULTS[k] for k in ("indeterminate", "on_input_error", "on_error")}
    if run["diff_on"] and not stopped:
        run["exit"] = _diff_exit(run, opts)
    elif run["org_on"] and not stopped:
        run["exit"] = _org_exit(run, opts)
    else:
        run["exit"] = exitcode.action_code(run["targets"], opts, run["report_only"], stopped,
                                           run["internal_errors"])
    run["exit_before_licence"] = run["exit"]
    if run["licence_loss_fails"]:   # §9.3: `on-licence-loss: fail` -> 1 (an input error keeps its 2)
        run["exit"] = exitcode.heaviest([run["exit"], 1])
    run["detector_exit"] = exitcode.detector_code(run["targets"], stopped)
    try:
        _report(run, stopped)
    except Exception as e:  # rendering never changes the gate's result; on-error decides only when it is "fail"
        traceback.print_exc(file=sys.stderr)
        gh.warning("IsoCheck: internal error while writing the summary (%s)" % type(e).__name__, title="IsoCheck")
        if run["on_error"] == "fail":
            run["exit"] = exitcode.heaviest([run["exit"], 2])
    return run["exit"], run


def _report(run, stopped):
    if run["manifest_problems"]:
        gh.error("bundled files do not match vendor/MANIFEST.json (%d problem(s), first: %s); the detector was not "
                 "run" % (len(run["manifest_problems"]), run["manifest_problems"][0]), title="IsoCheck")
    for p in run["config_errors"]:
        gh.error("invalid input: %s" % p, title="IsoCheck")
    render.emit_licence_annotations(run)
    if not stopped and run["org_on"]:
        org_render.emit_annotations(run)
    elif not stopped and run["diff_on"]:
        diff_render.emit_annotations(run)
        for t in run["base"]["targets"]:
            k = t["result"]["kind"]
            if k == "input-error":
                gh.warning("base target %d (%s): input error (not counted: the base tree): %s"
                           % (t["n"], t["name"], t["result"]["message"]), title="IsoCheck")
            elif k == "internal":
                gh.warning("base target %d (%s): no verdict (internal error): %s" % (t["n"], t["name"],
                                                                                     t["result"]["message"]),
                           title="IsoCheck")
    elif not stopped:
        render.emit_annotations(run)
        for t in run["targets"]:
            k = t["result"]["kind"]
            if k == "input-error":
                lvl = gh.error if run["on_input_error"] == "fail" else gh.warning
                lvl("target %d (%s): input error: %s" % (t["n"], t["name"], t["result"]["message"]), title="IsoCheck")
            elif k == "internal":
                gh.warning("target %d (%s): no verdict (internal error): %s" % (t["n"], t["name"],
                                                                                t["result"]["message"]),
                           title="IsoCheck")
        if run["detector_exit"] == 3 and run["indeterminate"] == "warn" and not run["report_only"] \
                and not run["diff_on"]:
            gh.warning("INDETERMINATE only: not failing (indeterminate: warn). This also covers a referenced file "
                       "that was not supplied and a stale vendor snapshot.", title="IsoCheck")
    fc, ic = render.counts(run["targets"])
    gh.set_output("licence-state", run["licence_state"])
    gh.set_output("exit-code", run["detector_exit"])
    gh.set_output("report-paths", "\n".join(t["report_path"] for t in run["targets"] if t["report_path"]))
    gh.set_output("analyzed-at", run["analyzed_at"] or "")
    gh.set_output("finding-count", fc)
    gh.set_output("indeterminate-count", ic)
    for k in ("sarif-path", "junit-path", "diff-path", "org-path"):
        gh.set_output(k, run["paid_outputs"].get(k, ""))
    d, g = run.get("diff"), run.get("gate")
    gh.set_output("loosening-count", d["summary"]["loosening_count"] if d else "")
    gh.set_output("gate", g["result"] if g else "")
    gh.append_summary(org_render.summary(run) if run["org_on"] else
                      diff_render.summary(run) if run["diff_on"] else render.summary(run))


# ---------------------------------------------------------------------------------------------- work directory
def _work_path(work, name):
    return os.path.join(work, name)


def _write_json(work, name, doc):
    p = _work_path(work, name)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, p)


def _read_json(work, name):
    with open(_work_path(work, name), encoding="utf-8") as fh:
        return json.load(fh)


def record_error(work, step, message):
    """DIR/errors.json: [{"step", "message"}]. The message is ours (an exception's type at most, never its text)."""
    try:
        errs = _read_json(work, ERRORS)
        if not isinstance(errs, list):
            errs = []
    except (OSError, ValueError):
        errs = []
    errs.append({"step": step, "message": message})
    try:
        _write_json(work, ERRORS, errs)
    except OSError:
        pass


def read_errors(work):
    try:
        errs = _read_json(work, ERRORS)
    except (OSError, ValueError):
        return []
    return [e for e in errs if isinstance(e, dict) and isinstance(e.get("step"), str)
            and isinstance(e.get("message"), str)] if isinstance(errs, list) else []


# ---------------------------------------------------------------------------------------------- ① licence
def _key(env):
    """The raw key this run may use: none for a fork's pull request (§9.3), whatever the environment holds."""
    return "" if fork_head(env) else env.get(KEY_ENV, "")


def key_shape_ok(key):
    """L-1: the normalised key has the shape of a licence key (KEY_SHAPE). '' is not judged here (no key)."""
    return bool(KEY_SHAPE.match(key))


def cmd_licence_prep(work, env):
    """The cache key (a hash only), the restore prefix and the emptied cache directory; all '' without a key, for a
    fork, without RUNNER_TEMP, or while the identifiers are unset (the cache steps are skipped then)."""
    outs = {"cache-key": "", "cache-restore-prefix": "", "cache-path": ""}
    try:
        from . import licence, licence_config   # RG J-85: the licence steps only
        rt = env.get("RUNNER_TEMP") or ""
        if rt and os.path.isabs(rt) and key_shape_ok(licence.normalise_key(_key(env))):   # L-1: no cache
            ref = licence_config.provider_ref()
            outs = licence.prepare(_key(env), rt, licence.SystemClock(), licence_config.PROVIDER,
                                   ref.get("organization_id"), ref.get("benefit_id"))
    except Exception as e:
        record_error(work, "licence-prep", "the cache key could not be prepared (%s)" % type(e).__name__)
        outs = {"cache-key": "", "cache-restore-prefix": "", "cache-path": ""}
    for k in ("cache-key", "cache-restore-prefix", "cache-path"):
        gh.set_output(k, outs[k])


def cmd_licence(work, env):
    """One verification per run at most (§9.1). Writes DIR/licence.json and the `tier` and `cache-save` outputs.
    A free state is written first, so that a failure below never leaves the run without one."""
    from . import licence, licence_config   # RG J-85: the licence steps only
    ref = licence_config.provider_ref()
    configured = licence.identifiers_set(ref.get("organization_id"), ref.get("benefit_id"))
    doc = licence_state.free_no_key() if configured else licence_state.free_unconfigured()
    save = False
    key = licence.normalise_key(_key(env))
    if configured and key and not key_shape_ok(key):
        # L-1: a key of another shape cannot be valid: FREE_INVALID, nothing sent, no cache read or written. The
        # document carries the key hash's first 8 hex digits, as every state decided for a key does.
        doc = licence_state.make("FREE_INVALID", None, licence.key_hash(licence_config.PROVIDER,
                                                                        ref.get("organization_id"), key)[:8])
        try:
            _write_json(work, LICENCE, doc)
        except OSError:
            pass
        gh.set_output("tier", licence_state.mode(doc))
        gh.set_output("cache-save", "false")
        return
    try:
        _write_json(work, LICENCE, doc)
        new, save = licence.run(_key(env), env.get("IC_CACHE_PATH", ""), env.get("IC_CACHE_HIT", ""),
                                licence_config.adapter(), ref)
        doc = licence_state.validate(new)
        _write_json(work, LICENCE, doc)
    except Exception as e:
        save = False
        record_error(work, "licence", "the licence step failed (%s)" % type(e).__name__)
        if configured and key:   # fail-open for a configured build (RG, FP J-61)
            doc = licence_state.make("PAID_UNVERIFIED", unverified_cause="action_side")
        try:
            _write_json(work, LICENCE, doc)
        except OSError:
            pass
    gh.set_output("tier", licence_state.mode(doc))
    gh.set_output("cache-save", "true" if save else "false")


def read_licence(work):
    """(licence-state document or None, problem or None)."""
    try:
        return licence_state.validate(_read_json(work, LICENCE)), None
    except FileNotFoundError:
        return None, "the licence step did not run (no licence.json); the run is free"
    except (OSError, ValueError, RecursionError):
        return None, "licence.json could not be read; the run is free"


def resolve_tier(work, tier):
    """RG J-38: (tier, licence-state document or None, notes). `--tier` must be licence.json's mode; else free."""
    notes = ["%s: %s" % (e["step"], e["message"]) for e in read_errors(work)]
    lic, problem = read_licence(work)
    if problem:
        return "free", None, notes + [problem]
    if licence_state.mode(lic) != tier:
        return "free", None, notes + ["the tier given (%s) is not the licence state's (%s); the run is free"
                                      % (tier, lic["state"])]
    return tier, lic, notes


def cmd_scan(work, env, tier):
    tier, lic, notes = resolve_tier(work, tier)
    code, _run = scan(env, tier=tier, lic=lic, licence_notes=notes)
    return code


def cmd_cleanup(work, env):
    """The work directory and the licence cache directory (after the save step), each only when it is the path
    action.yml / licence-prep made under RUNNER_TEMP."""
    rt = env.get("RUNNER_TEMP") or ""
    if not rt:
        return
    rt = os.path.abspath(rt)
    w = os.path.abspath(work)
    if os.path.dirname(w) == rt and os.path.basename(w).startswith(WORK_PREFIX) and not os.path.islink(w):
        shutil.rmtree(w, ignore_errors=True)
    cache_dir = env.get("IC_CACHE_PATH") or ""
    if cache_dir and os.path.abspath(cache_dir) == os.path.join(rt, LICENCE_CACHE_DIRNAME) \
            and not os.path.islink(cache_dir):
        shutil.rmtree(cache_dir, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m wrapper")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("licence-prep", "licence", "scan", "cleanup"):
        sp = sub.add_parser(name)
        sp.add_argument("--work", required=True)
        if name == "scan":
            sp.add_argument("--tier", choices=TIERS, required=True)
    args = ap.parse_args(argv)
    env = os.environ
    try:
        if args.cmd == "scan":
            return cmd_scan(args.work, env, args.tier)
        {"licence-prep": cmd_licence_prep, "licence": cmd_licence, "cleanup": cmd_cleanup}[args.cmd](args.work, env)
        return 0
    except Exception as e:
        if args.cmd in ("licence-prep", "licence"):   # the key is in these steps' environment: no traceback
            record_error(args.work, args.cmd, "internal error (%s)" % type(e).__name__)
            return 0
        traceback.print_exc(file=sys.stderr)
        gh.warning("IsoCheck: internal error of the wrapper (%s)" % type(e).__name__, title="IsoCheck")
        if args.cmd == "cleanup":
            return 0
        return 2 if (env.get("IC_ON_ERROR") or "").strip() == "fail" else 0


if __name__ == "__main__":
    # The wrapper's own stdout (workflow commands, the detector's stderr in a log group): LF on every runner (T-12 fix;
    # with -X utf8 from action.yml it is also UTF-8). Not done in main(): tests call main() with stdout redirected.
    sys.stdout.reconfigure(newline="\n")
    sys.exit(main())
