"""T-7 tests (BUSINESS-PHASE1-DESIGN.md §7, §14 T-7; T-6 report §8 item 8): the organisation-wide scan
`isocheck.org-scan/v1` and its wiring, and the diff's claim-added (the mirror image of claim-withdrawn).

  python3 -B -m unittest discover -s action/tests -v

* ClaimAdded: wrapper.diff on hand-made verdicts, then base / head trees run through the paid `mode: diff`
  (tests/test_t6_diff.py's harness): a persistence-intent comment added while the writable state-path bind stays is
  claim-added (first in the summary, a warning, `fail-on-claim-added: true` fails); with the bind removed too it is
  an improvement.
* OrgInputs: the pure parts of wrapper.org (lines, max-repos, fail-on, classify).
* Org: several small trees side by side in one workspace, run through `wrapper scan` in the paid tier
  (in-process, a PAID_VERIFIED licence-state document): the aggregate, the head of the summary (S3 list, 20 + the
  rest), max-repos, unreadable / missing / duplicate / nested / no-target repositories, explicit targets across
  repositories, the 20-target limit per repository, the gate, determinism (the same bytes from the same set of
  inputs, whatever their order, and from the verdict files alone), I-1 for every report, and stale report cleanup.
"""
import contextlib
import io
import json
import os
import random
import shutil
import sys
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
sys.dont_write_bytecode = True
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)

import test_t2_scan as T2  # noqa: E402
import test_t6_diff as T6  # noqa: E402
from wrapper import __main__ as entry  # noqa: E402
from wrapper import diff, licence_state as LS, org, org_render, selection  # noqa: E402

AT, PY = T2.AT, T2.PY
PAID = T6.PAID
_TMP = {"root": None}


def setUpModule():
    _TMP["root"] = tempfile.mkdtemp(prefix="ic-t7-")
    T6.setUpModule()


def tearDownModule():
    shutil.rmtree(_TMP["root"], ignore_errors=True)
    T6.tearDownModule()


CLAIM = T6.CLAIM                                                     # S3 FINDING
PRIV_DC = '{"image": "mcr.microsoft.com/devcontainers/base", "privileged": true}\n'   # S5 FINDING
CLEAN = "services:\n  agent:\n    image: alpine\n    user: \"1000\"\n    network_mode: none\n"
BROKEN = "services: [\n"
# From the development bench (as T6.CLAIM): None where it is absent; the tests that use them call T2.need_bench().
HOMEBIND = T6.bench("compose/c-s4-homebind/compose.yaml") if T2.HAS_BENCH else None   # S4 FINDING: ~/.cache/pip bind
DATASTORE = HOMEBIND and HOMEBIND.replace("    image: myagent\n",
                                          "    image: myagent\n    # persistent datastore: intended\n")
MARKED = T6.MARKED                                                   # bound to the docker-sandboxes snapshot


class Org(object):
    """One paid `mode: org` run of `wrapper scan`, in-process. repos: {name: {path: text}} written under the
    workspace (a value None: nothing is written)."""

    def __init__(self, trees, tier="paid", lic=PAID, ws=None, **inputs):
        self.tmp = tempfile.mkdtemp(dir=_TMP["root"])
        self.ws = ws or os.path.join(self.tmp, "ws")
        self.rt = os.path.join(self.tmp, "rt")
        os.makedirs(self.rt)
        os.makedirs(self.ws, exist_ok=True)
        for name, files in trees.items():
            if files is not None:
                d = os.path.join(self.ws, *name.split("/"))
                os.makedirs(d, exist_ok=True)
                T2.write_tree(d, files)
        self.env = {"GITHUB_WORKSPACE": self.ws, "RUNNER_TEMP": self.rt,
                    "GITHUB_OUTPUT": os.path.join(self.tmp, "output.txt"),
                    "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "summary.md"), "PATH": os.environ.get("PATH", ""),
                    "IC_MODE": "org", "IC_ANALYZED_AT": AT}
        if "repos" not in inputs and "repos_file" not in inputs:
            inputs["repos"] = "\n".join(trees) + "\n"
        for k, v in inputs.items():
            self.env["IC_" + k.upper()] = v
        self.tier, self.lic = tier, lic

    def run(self):
        for p in (self.env["GITHUB_OUTPUT"], self.env["GITHUB_STEP_SUMMARY"]):
            if os.path.exists(p):
                os.remove(p)
        buf = io.StringIO()
        gh_env = {k: self.env[k] for k in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
        with contextlib.redirect_stdout(buf), mock.patch.dict(os.environ, gh_env):
            self.code, self.rec = entry.scan(self.env, clock=lambda: AT, python=PY, tier=self.tier, lic=self.lic)
        self.log = buf.getvalue()
        self.outputs = T2.parse_outputs(self.env["GITHUB_OUTPUT"]) if os.path.exists(self.env["GITHUB_OUTPUT"]) \
            else {}
        sp = self.env["GITHUB_STEP_SUMMARY"]
        self.summary = ""
        if os.path.exists(sp):
            with open(sp, encoding="utf-8") as fh:
                self.summary = fh.read()
        self.out = os.path.join(self.rt, entry.OUT_DIR_DEFAULT)
        self.doc = self.rec.get("org")
        return self

    def bytes(self, rel=org.FILE_NAME):
        with open(os.path.join(self.out, *rel.split("/")), "rb") as fh:
            return fh.read()

    def repo(self, name):
        return next(r for r in self.doc["repos"] if r["name"] == name)

    def skipped(self):
        return [(s["name"], s["reason"]) for s in self.doc["skipped"]]

    def annotations(self):
        return [l for l in self.log.splitlines() if l.startswith(("::error", "::warning", "::notice"))]


def run_org(trees, **kw):
    return Org(trees, **kw).run()


# --------------------------------------------------------------------------------------------- claim-added
def V(p=None, cv=None):
    return T6.V(p or {}, cv)


class ClaimAdded(unittest.TestCase):
    def test_rule(self):
        note = {"source": "c.yaml", "text": "# persistent datastore: intended", "implies_isolation": False}
        b, h = V({}), V({"claims": [note]})
        self.assertEqual(diff.claim_added(b, h, "S4", []), ["# persistent datastore: intended"])
        self.assertEqual(diff.claim_added(h, h, "S4", []), [])                     # nothing added
        moved = V({"claims": [dict(note, source="other.yaml")]})
        self.assertEqual(diff.claim_added(h, moved, "S4", []), [])                  # moved, not added
        tight4 = [{"field": "mounts", "class": "S4", "classes": ["S4"]}]
        tight5 = [{"field": "privileged", "class": "S5", "classes": ["S5"]}]
        self.assertEqual(diff.claim_added(b, h, "S4", tight4), [])                  # S4 really tightened
        self.assertEqual(diff.claim_added(b, h, "S4", tight5), ["# persistent datastore: intended"])
        # target_diff: S4 FINDING -> PASS with the claim added and no S4 tightening
        side = lambda v: {"files": ["c.yaml"], "verdict": v, "report": b"{}", "result": {"kind": "verdict"}}
        t = diff.target_diff("t", side(V({}, {"S4": "FINDING"})), side(V({"claims": [note]})))
        self.assertEqual(t["classes"], [{"class": "S4", "base": "FINDING", "head": "PASS", "change": "claim-added",
                                         "added_claims": ["# persistent datastore: intended"]}])
        doc = diff.build([("t", side(V({}, {"S4": "FINDING"})), side(V({"claims": [note]})))], AT)
        self.assertEqual(doc["summary"]["claim_added_count"], 1)
        # an improvement with no claim added stays an improvement
        t = diff.target_diff("t", side(V({}, {"S4": "FINDING"})), side(V({})))
        self.assertEqual(t["classes"][0]["change"], "improvement")

    def test_gate(self):
        t = {"name": "t", "status": "both", "loosening": [], "tightening": [], "changed_unordered": [],
             "findings": {"added": [], "removed": [], "changed": []}, "files_change": {"added": [], "removed": []},
             "classes": [{"class": "S4", "base": "FINDING", "head": "PASS", "change": "claim-added"}]}
        doc = {"targets": [t]}
        rows = (({}, "pass"), ({"fail_on_claim_added": True}, "fail"),
                ({"fail_on_claim_added": True, "fail_on": "none"}, "pass"),
                ({"fail_on_claim_withdrawn": True}, "pass"), ({"fail_on": "any-change"}, "pass"))
        for kw, want in rows:
            with self.subTest(kw=kw):
                g = diff.gate(doc, **kw)
                self.assertEqual(g["result"], want)
                if want == "pass" and kw.get("fail_on") != "none":
                    self.assertEqual(g["warnings"], ["t: S4 FINDING -> PASS (claim-added)"])

    def test_end_to_end(self):
        T2.need_bench()
        d = T6.run_diff({"compose.yaml": HOMEBIND}, {"compose.yaml": DATASTORE})
        t = d.target()
        self.assertEqual(t["classes"], [{"class": "S4", "base": "FINDING", "head": "PASS", "change": "claim-added",
                                         "added_claims": ["# persistent datastore: intended"]}])
        self.assertEqual((t["loosening"], t["tightening"]), ([], []))
        self.assertEqual((d.doc["summary"]["claim_added_count"], d.code, d.outputs["gate"]), (1, 0, "pass"))
        self.assertIn("::warning title=IsoCheck diff - compose.yaml::S4 Inter-session persistence: FINDING -> PASS "
                      "(claim-added)", d.log)
        i = d.summary.index("**Claim added in compose.yaml:** S4 FINDING → PASS only because the claim")
        self.assertLess(i, d.summary.index("**Result:"))
        self.assertLess(i, d.summary.index("| class |"))
        self.assertIn("claim-added 1", d.summary)
        f = T6.run_diff({"compose.yaml": HOMEBIND}, {"compose.yaml": DATASTORE}, fail_on_claim_added="true")
        self.assertEqual((f.code, f.outputs["gate"]), (1, "fail"))
        self.assertIn("`fail-on-claim-added: true`", f.summary)
        # the bind removed as well: S4 really tightened, an improvement
        nobind = DATASTORE.split("    volumes:")[0]
        r = T6.run_diff({"compose.yaml": HOMEBIND}, {"compose.yaml": nobind})
        self.assertEqual([(c["class"], c["change"]) for c in r.target()["classes"]], [("S4", "improvement")])
        self.assertEqual(r.doc["summary"]["claim_added_count"], 0)

    def test_option_is_checked_only_by_the_paid_diff(self):
        d = T6.run_diff({"compose.yaml": T6.OPEN}, {"compose.yaml": T6.OPEN}, fail_on_claim_added="yes")
        self.assertEqual((d.code, d.rec["config_errors"]), (2, ["fail-on-claim-added: 'yes' is not one of false, "
                                                                "true"]))
        s = T6.run_diff({"compose.yaml": T6.OPEN}, {"compose.yaml": T6.OPEN}, mode="scan", fail_on_claim_added="yes")
        self.assertEqual(s.code, 0)


# --------------------------------------------------------------------------------------------- org: pure inputs
class OrgInputs(unittest.TestCase):
    def test_lines_and_options(self):
        self.assertEqual(org.repos_lines(" a \n\n b\n"), ["a", "b"])
        self.assertEqual(org.file_lines("# list\na\n  # b\n\nc\n"), ["a", "c"])
        self.assertEqual(org.parse_max_repos(""), (100, None))
        self.assertEqual(org.parse_max_repos("7"), (7, None))
        for bad in ("0", "-1", "x", "1.5", "１"):
            self.assertIsNotNone(org.parse_max_repos(bad)[1], bad)
        self.assertEqual(org.parse_fail_on(""), ("none", None))
        self.assertEqual(org.parse_fail_on("finding"), ("finding", None))
        self.assertIsNotNone(org.parse_fail_on("loosening")[1])   # a diff value is not an org value
        self.assertEqual(org.MAX_TARGETS_PER_REPO, selection.MAX_DISCOVERED)

    def test_classify_is_order_free(self):
        ws = tempfile.mkdtemp(dir=_TMP["root"])
        for n in ("a", "b", "c", "d"):
            os.makedirs(os.path.join(ws, n))
        entries = ["d", "./a", "b/", "a", "c", "zz", "/abs", "../out"]
        want = None
        for seed in range(6):
            e = list(entries)
            random.Random(seed).shuffle(e)
            got = org.classify(ws, e, 2, lambda tree: not tree.endswith("c"))
            if want is None:
                want = got
            self.assertEqual(got, want)
        to_scan, skipped, problems = want
        self.assertEqual(([r["name"] for r in to_scan], problems), (["a", "b"], []))
        self.assertEqual(sorted((s["name"], s["reason"]) for s in skipped),
                         [("../out", "outside-workspace"), ("/abs", "absolute-path"), ("a", "duplicate"),
                          ("c", "no-target"), ("d", "over-max-repos"), ("zz", "not-a-directory")])


# --------------------------------------------------------------------------------------------- org: synthetic trees
def mixed():
    T2.need_bench()
    return {"r/alpha": {"compose.yaml": CLAIM},
            "r/beta": {".devcontainer/devcontainer.json": PRIV_DC},
            "r/gamma": {"README.md": "no target here\n"},
            "r/delta": {"compose.yaml": BROKEN},
            "r/epsilon": {"compose.yaml": T6.bench("compose/c-comp-s4-regression/compose.yaml"),
                          "compose.override.yaml": T6.bench("compose/c-comp-s4-regression/compose.override.yaml")},
            "r/zeta": {"compose.yaml": MARKED}}


class OrgScan(unittest.TestCase):
    def test_aggregate_and_summary(self):
        T2.need_bench()
        o = run_org(mixed(), repos="r/zeta\nr/alpha\nr/missing\nr/gamma\nr/beta\nr/delta\nr/epsilon\n./r/alpha\n")
        d = o.doc
        self.assertEqual((d["schema"], d["analyzed_at"], d["limits"]),
                         ("isocheck.org-scan/v1", AT, {"max_repos": 100, "max_targets_per_repo": 20}))
        self.assertEqual(sorted(d), ["analyzed_at", "limits", "repos", "rollup", "schema", "skipped"])
        self.assertEqual([r["name"] for r in d["repos"]], ["r/alpha", "r/beta", "r/delta", "r/epsilon", "r/zeta"])
        self.assertEqual(o.skipped(), [("r/alpha", "duplicate"), ("r/gamma", "no-target"),
                                       ("r/missing", "not-a-directory")])
        a = o.repo("r/alpha")["targets"][0]
        self.assertEqual((a["name"], a["files"], a["exit_code"], a["class_verdicts"]["S3"], a["report_path"]),
                         ("compose.yaml", ["compose.yaml"], 1, "FINDING", "reports/org/1/1.json"))
        self.assertEqual(o.repo("r/delta")["targets"][0]["error"], "input-error")
        self.assertEqual(o.repo("r/delta")["worst_exit_code"], 2)
        e = o.repo("r/epsilon")["targets"][0]
        self.assertEqual(e["files"], ["compose.yaml", "compose.override.yaml"])   # §4.2 discovery per repository
        ru = d["rollup"]
        self.assertEqual((ru["repos_scanned"], ru["repos_skipped"], ru["targets"], ru["targets_input_error"],
                          ru["targets_with_s3_finding"]), (5, 3, 5, 1, 2))
        self.assertEqual(ru["class_counts"]["S5"], {"PASS": 3, "INDETERMINATE": 0, "FINDING": 1, "NOT_APPLICABLE": 0})
        # zeta: bound to docker-sandboxes, whose blocked egress the Compose network overrides (T-6 report §6.2)
        self.assertEqual(ru["repos_with_finding"], {"S1": 0, "S2": 0, "S3": 2, "S4": 1, "S5": 1})
        # epsilon: the override made /data writable (S4); zeta: compose.yaml weakened the snapshot's egress (S3)
        self.assertEqual(ru["composition_regressions"], 2)
        self.assertEqual(ru["snapshot_bound_targets"], {"docker-sandboxes": 1, "stale": 0})
        # report-only by default (§7): exit 0, the would-be failures are warnings
        self.assertEqual((o.code, o.outputs["gate"], o.outputs["org-path"]),
                         (0, "pass", os.path.join(os.path.abspath(o.out), org.FILE_NAME)))
        self.assertEqual(o.outputs["report-paths"].split("\n"),
                         [os.path.join(os.path.abspath(o.out), *p.split("/")) for p in
                          ("reports/org/1/1.json", "reports/org/2/1.json", "reports/org/4/1.json",
                           "reports/org/5/1.json")])
        self.assertEqual((o.outputs["exit-code"], o.outputs["finding-count"]),
                         ("2", str(sum(ru["class_counts"][c]["FINDING"] for c in ru["class_counts"]))))
        self.assertIn("::warning title=IsoCheck org::repository r/missing not scanned", o.log)
        self.assertNotIn("::error", o.log)
        # the summary starts with the S3 list, right under the licence band
        s = o.summary
        i = s.index("**S3 FINDING — egress open while isolation is claimed: 2 targets in 2 repositories.**")
        self.assertLess(i, s.index("analyzed_at "))
        self.assertLess(i, s.index("**Result:"))
        self.assertIn("- r/alpha / compose.yaml", s)
        self.assertIn("- r/zeta / compose.yaml", s)
        self.assertIn("r/missing: not-a-directory", s)
        self.assertIn("r/delta / compose.yaml: input-error", s)

    def test_gate_finding(self):
        T2.need_bench()
        repos = {k: v for k, v in mixed().items() if k != "r/delta"}
        o = run_org(repos, fail_on="finding")
        self.assertEqual((o.code, o.outputs["gate"]), (1, "fail"))
        self.assertIn("::error title=IsoCheck org::r/alpha / compose.yaml: FINDING at or above fail-severity", o.log)
        self.assertEqual(run_org(mixed(), fail_on="finding").code, 2)                       # delta's input error
        self.assertEqual(run_org(mixed(), fail_on="finding", on_input_error="warn").code, 1)
        clean = run_org({"x": {"compose.yaml": CLEAN}}, fail_on="finding")
        self.assertEqual((clean.code, clean.outputs["gate"]), (0, "pass"))
        self.assertEqual(run_org(mixed(), fail_on="loosening").code, 2)                    # a diff value

    def test_s3_list_is_20_and_the_rest(self):
        T2.need_bench()
        repos = {"r%02d" % i: {"compose.yaml": CLAIM} for i in range(23)}
        o = run_org(repos)
        hits = org.s3_findings(o.doc)
        self.assertEqual(len(hits), 23)
        s = o.summary
        self.assertIn("23 targets in 23 repositories", s)
        head = s[:s.index("analyzed_at ")]
        listed = [l for l in head.splitlines() if l.startswith("- r") and "/ compose.yaml" in l]
        self.assertEqual([l.split(" ")[1] for l in listed], ["r%02d" % i for i in range(20)])
        self.assertIn("- … and 3 more (see isocheck-org.json)", s)

    def test_max_repos(self):
        repos = {"r%d" % i: {"compose.yaml": CLEAN} for i in range(4)}
        repos["r0a"] = {"README.md": "x\n"}                       # no target: does not use up the limit
        o = run_org(repos, max_repos="2")
        self.assertEqual([r["name"] for r in o.doc["repos"]], ["r0", "r1"])
        self.assertEqual(o.skipped(), [("r0a", "no-target"), ("r2", "over-max-repos"), ("r3", "over-max-repos")])
        self.assertEqual(o.doc["limits"]["max_repos"], 2)
        self.assertEqual(run_org(repos, max_repos="0").code, 2)

    def test_default_max_repos_is_100(self):
        repos = {"r%03d" % i: {"compose.yaml": CLEAN} for i in range(101)}
        o = run_org(repos)
        self.assertEqual((o.doc["rollup"]["repos_scanned"], o.skipped()), (100, [("r100", "over-max-repos")]))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can read any directory")
    def test_unreadable_repository_is_recorded_and_the_rest_go_on(self):
        T2.need_bench()
        o = Org({"a": {"compose.yaml": CLAIM}, "b": {"compose.yaml": CLEAN}})
        locked = os.path.join(o.ws, "a")
        os.chmod(locked, 0)
        try:
            o.run()
        finally:
            os.chmod(locked, 0o755)
        self.assertEqual((o.code, o.skipped(), [r["name"] for r in o.doc["repos"]]), (0, [("a", "unreadable")], ["b"]))
        self.assertIn("repository a not scanned: the directory could not be read", o.log)

    def test_nested_and_input_errors(self):
        T2.need_bench()
        o = run_org({"r": {"compose.yaml": CLEAN}, "r/inner": {"compose.yaml": CLEAN}})
        self.assertEqual(o.code, 2)
        self.assertIn("'r/inner' is inside 'r'", o.rec["config_errors"][0])
        self.assertFalse(os.path.exists(os.path.join(o.out, org.FILE_NAME)))
        self.assertIn("Invalid input; nothing was scanned (exit 2).", o.summary)
        e = run_org({}, repos="")
        self.assertEqual(e.rec["config_errors"], ["repos: required for mode org (or repos-file): the checked-out "
                                                  "repository paths"])
        f = run_org({"a": {"compose.yaml": CLEAN}}, repos="", repos_file="nope.txt")
        self.assertEqual((f.code, f.rec["config_errors"]), (2, ["repos-file: 'nope.txt' is not a file"]))
        # a symlink to a listed repository is the same repository
        o = Org({"a": {"compose.yaml": CLAIM}}, repos="a\nlink\n")
        os.symlink(os.path.join(o.ws, "a"), os.path.join(o.ws, "link"))
        o.run()
        self.assertEqual((o.code, [r["name"] for r in o.doc["repos"]]), (0, ["a"]))
        self.assertEqual(o.doc["skipped"][0]["duplicate_of"], "a")
        # every repository skipped: an empty aggregate, exit 0
        n = run_org({"a": {"README.md": "x\n"}}, repos="a\nb\n")
        self.assertEqual((n.code, n.doc["repos"], n.skipped()), (0, [], [("a", "no-target"), ("b", "not-a-directory")]))
        self.assertIn("**No repository was scanned.**", n.summary)

    def test_repos_file_and_explicit_targets(self):
        T2.need_bench()
        repos = {"one": {"compose.yaml": CLEAN, "compose.override.yaml": "services:\n  agent:\n    privileged: true\n"},
                 "two": {"compose.yaml": CLAIM},
                 "three": {"other.yaml": CLEAN}}
        o = Org(repos, repos="one\n", repos_file="list.txt",
                targets="stack: compose.yaml compose.override.yaml\n")
        T2.write_tree(o.ws, {"list.txt": "# the rest\nthree\n\ntwo\n"})
        o.run()
        self.assertEqual([r["name"] for r in o.doc["repos"]], ["one", "two"])
        self.assertEqual(o.skipped(), [("three", "no-target")])
        self.assertEqual([t["files"] for t in o.repo("one")["targets"]], [["compose.yaml", "compose.override.yaml"]])
        self.assertEqual([t["files"] for t in o.repo("two")["targets"]], [["compose.yaml"]])   # missing file left out
        self.assertEqual(o.repo("one")["targets"][0]["class_verdicts"]["S5"], "FINDING")
        self.assertEqual(o.rec["selection"], "targets")

    def test_twenty_targets_per_repository(self):
        targets = "".join("t%02d: compose.yaml\n" % i for i in range(21))
        o = run_org({"a": {"compose.yaml": CLEAN}}, targets=targets)
        r = o.repo("a")
        self.assertEqual((len(r["targets"]), r["skipped_targets"]),
                         (20, [{"name": "t20", "files": ["compose.yaml"], "reason": "over-limit"}]))

    def test_deterministic_and_pure(self):
        T2.need_bench()
        repos = mixed()
        repos["r/eta"] = {".devcontainer/devcontainer.json": PRIV_DC, "compose.yaml": CLAIM}   # two targets
        names = list(repos)
        runs = [run_org(repos)]
        rev = "\n".join(reversed(names)) + "\n"
        runs.append(run_org(repos, repos=rev))                                    # another order
        o = Org(repos, repos="", repos_file="list.txt")                           # through repos-file
        T2.write_tree(o.ws, {"list.txt": "\n".join(sorted(names, key=len)) + "\n"})
        runs.append(o.run())
        runs.append(run_org(repos, ws=os.path.join(_TMP["root"], "elsewhere", "deeper", "ws")))   # another place
        data = runs[0].bytes()
        for r in runs[1:]:
            self.assertEqual(r.bytes(), data)
        self.assertEqual(data, org.dumps(json.loads(data)).encode("utf-8"))     # canonical form
        for r in runs:
            for p in (r.tmp, os.path.realpath(r.tmp), r.ws):
                self.assertNotIn(p.encode("utf-8"), data)
        for word in (b"licence", b"PAID", b"abcdef12", b"key"):
            self.assertNotIn(word, data)
        # pure: the document rebuilt from the verdict files on disk (in a shuffled order) is the same bytes
        r = runs[0]
        doc = json.loads(data)
        rebuilt = []
        for i, rep in enumerate(doc["repos"], 1):
            ts = []
            for t in rep["targets"]:
                tt = next(x for x in r.rec["org_targets"] if x["repo"] == rep["name"] and x["name"] == t["name"])
                b = r.bytes(t["report_path"]) if t["report_path"] else None
                ts.append({"n": tt["n"], "name": t["name"], "files": t["files"], "result": tt["result"],
                           "report": b, "verdict": json.loads(b) if b else None})
            ts.reverse()                                                      # the targets' order given
            rebuilt.append({"name": rep["name"], "targets": ts, "skipped_targets": rep["skipped_targets"]})
        random.Random(0).shuffle(rebuilt)
        skipped = [{k: v for k, v in s.items() if k != "detail"} for s in doc["skipped"]][::-1]
        self.assertEqual(org.render(AT, 100, rebuilt, skipped), data)
        self.assertEqual(len(next(x for x in doc["repos"] if x["name"] == "r/eta")["targets"]), 2)
        # each report is the public CLI's bytes at that repository's root (I-1), with the shared analyzed_at
        for rep in doc["repos"]:
            for t in rep["targets"]:
                if t["report_path"]:
                    code, out = T2.reference_cli(os.path.join(r.ws, *rep["name"].split("/")), t["files"])
                    self.assertEqual(r.bytes(t["report_path"]), out, (rep["name"], t["name"]))
                    self.assertEqual((json.loads(out)["analyzed_at"], code), (AT, t["exit_code"]))

    def test_stale_reports_are_removed(self):
        o = run_org({"a": {"compose.yaml": CLEAN}, "b": {"compose.yaml": CLEAN}, "c": {"compose.yaml": CLEAN}})
        self.assertTrue(os.path.isfile(os.path.join(o.out, "reports", "org", "3", "1.json")))
        o.env["IC_REPOS"] = "a\n"
        o.run()
        self.assertEqual(sorted(os.listdir(os.path.join(o.out, "reports", "org"))), ["1"])
        # a free run afterwards leaves no paid file behind
        o.tier, o.lic = "free", LS.free_unconfigured()
        o.run()
        self.assertFalse(os.path.exists(os.path.join(o.out, org.FILE_NAME)))
        self.assertFalse(os.path.exists(os.path.join(o.out, "reports", "org", "1")))
        self.assertEqual((o.code, o.rec["report_only_reason"], o.outputs["org-path"]), (0, "free", ""))

    def test_free_tier_org_is_unchanged(self):
        T2.need_bench()
        o = Org({"a": {"compose.yaml": CLAIM}}, tier="free", lic=LS.free_unconfigured())
        T2.write_tree(o.ws, {"compose.yaml": T6.PRIV})
        o.run()
        self.assertEqual((o.code, o.rec["org"], o.outputs["org-path"], o.outputs["finding-count"]), (0, None, "", "1"))
        self.assertIn("report-only scan of the working tree only", o.summary)


class ActionYml(unittest.TestCase):
    def test_every_input_but_the_key_reaches_the_scan_step(self):
        try:
            import yaml
        except ImportError:
            raise unittest.SkipTest("PyYAML not installed for the test interpreter")
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        scan = next(s for s in doc["runs"]["steps"] if s.get("id") == "scan")
        for name in doc["inputs"]:
            if name == "licence-key":
                continue
            var = "IC_" + name.upper().replace("-", "_")
            self.assertEqual(scan["env"].get(var), "${{ inputs.%s }}" % name, name)
            self.assertIn(var, entry.ENV.values(), name)
        self.assertNotIn("until T-7", json.dumps(doc))


class OrgRender(unittest.TestCase):
    def test_summary_lists_20_from_a_built_document(self):
        def target(n, s3):
            v = {"class_verdicts": {"S1": "PASS", "S2": "PASS", "S3": s3, "S4": "PASS", "S5": "PASS"},
                 "overall": s3, "findings": []}
            return {"n": n, "name": "t%d" % n, "files": ["c.yaml"], "result": {"kind": "verdict", "code": 0},
                    "verdict": v, "report": json.dumps(v).encode()}
        repos = [{"name": "repo%02d" % i, "targets": [target(1, "FINDING"), target(2, "PASS")], "skipped_targets": []}
                 for i in range(12)]
        doc = org.build(AT, 100, repos, [])
        self.assertEqual(len(org.s3_findings(doc)), 12)
        repos[0]["targets"].append(target(3, "FINDING"))
        for r in repos[:10]:
            r["targets"].append(target(4, "FINDING"))
        doc = org.build(AT, 100, repos, [])
        lines = org_render.s3_lines({"org_targets": []}, doc)
        self.assertEqual(lines[0], "**S3 FINDING — egress open while isolation is claimed: 23 targets in 12 "
                                   "repositories.**")
        self.assertEqual(len([l for l in lines if l.startswith("- repo")]), 20)
        self.assertEqual(lines[-1], "- … and 3 more (see isocheck-org.json)")
        self.assertEqual(lines[2], "- repo00 / t1")
        self.assertEqual(org_render.s3_lines({}, org.build(AT, 100, [], [])),
                         ["No target has an S3 FINDING (egress open while isolation is claimed)."])


if __name__ == "__main__":
    unittest.main()
