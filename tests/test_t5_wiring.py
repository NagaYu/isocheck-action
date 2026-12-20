"""T-5 tests (BUSINESS-PHASE1-DESIGN.md §2.1, §5.2, §9.1-§9.4, §14 T-5): the licence step wired into the Action, the
paid scan's SARIF / JUnit, and the modes' fallback when the licence is lost.

The action.yml steps are replayed in-process in their order (init, licence-prep, the actions/cache restore,
licence, the actions/cache save, scan, cleanup), each with the environment action.yml gives it and its own
GITHUB_OUTPUT file. actions/cache is simulated by a dictionary (exact key, then the restore prefix). Polar is the fake
server on 127.0.0.1 (tests/polar_fake.py); a "configured" build is the shipped code with test identifiers patched in
memory (wrapper/licence_config.py is never changed). An "unconfigured" build (configured=False) has the identifiers
set to None in memory: the FREE_UNCONFIGURED state of §9.1, kept as a test after T-11 set IsoCheck's own identifiers
(§12.2 step 5). Its base URL is still pointed at the fake server so that a request, if one were made, would be seen
and could never reach Polar.

Real processes (Processes) cannot be patched in memory, and the shipped licence_config.py points at Polar production
with IsoCheck's identifiers. They run a copy of the Action (action_copy: wrapper/ and vendor/, the shipped bytes but
for licence_config.py's base URL, which points at the fake server, and, for the unconfigured build, its identifiers,
which are None). No test sends a request to Polar.
"""
import contextlib
import datetime as _dt
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
sys.dont_write_bytecode = True
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)

import polar_fake as F  # noqa: E402
from test_t2_scan import AT, S3_BASE, S3_OVERRIDE, parse_outputs, write_tree  # noqa: E402
from wrapper import __main__ as entry  # noqa: E402
from wrapper import junit, licence, licence_config, licence_state as LS, render, sarif  # noqa: E402

PY = sys.executable
REPO = "owner/repo"
FINDING_TREE = {"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE}   # S3 FINDING: detector exit 1
CLEAN_TREE = {"compose.yaml": "services:\n  agent:\n    image: alpine\n    network_mode: none\n"}
_TMP = {"root": None}


def action_copy(dst, base_url, unset):
    """A copy of the Action's code under dst (wrapper/ and vendor/, as shipped), for real processes: its
    licence_config.py points at base_url (a fake server on 127.0.0.1) and, if unset, has the identifiers None.
    The shipped files are not changed. Returns dst (run `python -m wrapper` with cwd=dst)."""
    skip = shutil.ignore_patterns("__pycache__", "*.pyc")
    for sub in ("wrapper", "vendor"):
        shutil.copytree(os.path.join(ACTION, sub), os.path.join(dst, sub), ignore=skip)
    path = os.path.join(dst, "wrapper", "licence_config.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    subs = [(r"^BASE_URL = .*$", "BASE_URL = %r" % base_url)]
    if unset:
        subs += [(r"^ORGANIZATION_ID = .*$", "ORGANIZATION_ID = None"), (r"^BENEFIT_ID = .*$", "BENEFIT_ID = None")]
    for pattern, line in subs:
        src, n = re.subn(pattern, line, src, flags=re.M)
        if n != 1:
            raise AssertionError("licence_config.py: %s matched %d lines" % (pattern, n))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return dst


def setUpModule():
    _TMP["root"] = tempfile.mkdtemp(prefix="ic-t5-")
    F.RELEASE[0] = threading.Event()


def tearDownModule():
    shutil.rmtree(_TMP["root"], ignore_errors=True)


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def now_plus(days):
    t = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0) + _dt.timedelta(days=days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Pipeline(object):
    """One run of the Action's steps. key: the licence-key input (None = not given)."""

    def __init__(self, fake, store, files=None, key=None, configured=True, head_repo=None, base_files=None,
                 **inputs):
        self.fake, self.store, self.configured = fake, store, configured
        self.tmp = tempfile.mkdtemp(dir=_TMP["root"])
        self.ws, self.rt = os.path.join(self.tmp, "ws"), os.path.join(self.tmp, "rt")
        os.makedirs(self.ws)
        os.makedirs(self.rt)
        self.inputs = dict(inputs)
        if base_files is not None:   # mode diff: base and head checkouts side by side
            write_tree(os.path.join(self.ws, "base"), base_files)
            write_tree(os.path.join(self.ws, "head"), files or {})
            self.inputs.setdefault("base_path", "base")
            self.inputs.setdefault("head_path", "head")
        else:
            write_tree(self.ws, files or {})
        self.key = key
        self.head_repo = head_repo
        self.outputs, self.logs = {}, {}
        self.patches = [mock.patch.object(licence_config, "BASE_URL", fake.base)]
        if configured:
            self.patches += [mock.patch.object(licence_config, "ORGANIZATION_ID", F.ORG),
                             mock.patch.object(licence_config, "BENEFIT_ID", F.BENEFIT)]
        else:   # the unset state of §9.1 (the shipped identifiers are set since T-11)
            self.patches += [mock.patch.object(licence_config, "ORGANIZATION_ID", None),
                             mock.patch.object(licence_config, "BENEFIT_ID", None)]

    def env(self, step, **extra):
        e = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""), "RUNNER_TEMP": self.rt,
             "GITHUB_WORKSPACE": self.ws, "GITHUB_OUTPUT": os.path.join(self.tmp, "out-%s.txt" % step),
             "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "summary.md"), "IC_REPOSITORY": REPO,
             "IC_PR_HEAD_REPO": self.head_repo if self.head_repo is not None else ""}
        e.update(extra)
        return e

    def step(self, name, argv, env):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = entry.main(argv)
        self.logs[name] = out.getvalue() + err.getvalue()
        p = env["GITHUB_OUTPUT"]
        self.outputs[name] = parse_outputs(p) if os.path.exists(p) else {}
        return code

    def run(self, before_scan=None):
        for p in self.patches:
            p.start()
        try:
            self.work = tempfile.mkdtemp(prefix=entry.WORK_PREFIX, dir=self.rt)              # init
            key_env = {"IC_LICENCE_KEY": self.key or ""}
            self.step("licence-prep", ["licence-prep", "--work", self.work], self.env("licence-prep", **key_env))
            prep = self.outputs["licence-prep"]
            hit = ""
            if prep.get("cache-key"):                                                        # cache-restore
                hit = "false"
                found = self.store.get(prep["cache-key"])
                if found is not None:
                    hit = "true"
                else:
                    older = sorted(k for k in self.store if k.startswith(prep["cache-restore-prefix"]))
                    found = self.store[older[-1]] if older else None
                for n, b in (found or {}).items():
                    with open(os.path.join(prep["cache-path"], n), "wb") as fh:
                        fh.write(b)
            self.step("licence", ["licence", "--work", self.work],
                      self.env("licence", IC_CACHE_PATH=prep.get("cache-path", ""), IC_CACHE_HIT=hit, **key_env))
            lic_out = self.outputs["licence"]
            if lic_out.get("cache-save") == "true":                                           # cache-save
                d = prep["cache-path"]
                self.store[prep["cache-key"]] = {n: read_bytes(os.path.join(d, n)) for n in os.listdir(d)}
            try:
                with open(os.path.join(self.work, LS.FILENAME), encoding="utf-8") as fh:
                    self.licence_json = json.load(fh)
            except OSError:
                self.licence_json = None
            if before_scan:
                before_scan(self)
            ins = {"IC_" + k.upper(): v for k, v in self.inputs.items()}
            ins.update(IC_LICENCE_KEY_GIVEN="true" if self.key else "false", IC_WORK=self.work)
            self.tier_arg = lic_out.get("tier") or "free"
            self.code = self.step("scan", ["scan", "--work", self.work, "--tier", self.tier_arg],
                                  self.env("scan", IC_ANALYZED_AT=AT, **ins))
            self.step("cleanup", ["cleanup", "--work", self.work],
                      self.env("cleanup", IC_CACHE_PATH=prep.get("cache-path", "")))
        finally:
            for p in reversed(self.patches):
                p.stop()
        sp = os.path.join(self.tmp, "summary.md")
        self.summary = read_bytes(sp).decode("utf-8") if os.path.exists(sp) else ""
        self.scan_out = self.outputs["scan"]
        self.out_dir = os.path.join(self.rt, entry.OUT_DIR_DEFAULT)
        return self

    def out_dir_default(self):
        return os.path.join(self.rt, entry.OUT_DIR_DEFAULT)

    def reports(self):
        return [p for p in self.scan_out.get("report-paths", "").split("\n") if p]

    def annotations(self):
        return [l for l in self.logs["scan"].splitlines() if l.startswith("::")]


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = F.FakePolar()
        cls.store = {}

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def run_pipe(self, files=FINDING_TREE, name=None, behaviour=None, **kw):
        k = None
        if name is not None:
            k = F.key(name)
            if behaviour is not None:
                self.fake.behaviours[k] = behaviour
        before_scan = kw.pop("before_scan", None)
        store = kw.pop("store", self.store)
        p = Pipeline(self.fake, store, files, key=k, **kw).run(before_scan)
        p.k = k
        if k:   # the key is in no step output, log or summary (the files are checked by ZZNoKeyAnywhere)
            for blob in [p.summary, json.dumps(p.outputs)] + list(p.logs.values()):
                self.assertNotIn(k, blob)
                self.assertNotIn(F.SENTINEL, blob)
        return p

    def paid_files(self, p):
        return sorted(n for n in os.listdir(p.out_dir) if n in (sarif.FILE_NAME, junit.FILE_NAME)) \
            if os.path.isdir(p.out_dir) else []


# ------------------------------------------------------------------------------------------- unconfigured build
class UnconfiguredBuildIsAlwaysFree(Base):
    """A build with the identifiers unset (§9.1; in memory, the shipped ones are set since T-11): whatever the key,
    FREE_UNCONFIGURED, nothing sent, no cache, and never SARIF / JUnit, in every mode."""

    def test_any_key_any_mode(self):
        keys = [None, "unconf-plain", "unconf-would-be-valid"]
        self.fake.behaviours[F.key("unconf-would-be-valid")] = ("200", F.FAR_EXPIRY)
        for name in keys:
            for mode in ("scan", "diff", "org"):
                with self.subTest(key=name, mode=mode):
                    p = self.run_pipe(name=name, configured=False, mode=mode)
                    self.assertEqual(p.licence_json, LS.free_unconfigured())
                    self.assertEqual((p.outputs["licence"]["tier"], p.tier_arg), ("free", "free"))
                    self.assertEqual(p.outputs["licence-prep"]["cache-key"], "")
                    self.assertEqual(p.scan_out["licence-state"], "FREE_UNCONFIGURED")
                    self.assertEqual((p.scan_out["sarif-path"], p.scan_out["junit-path"]), ("", ""))
                    self.assertEqual(self.paid_files(p), [])
                    self.assertEqual(p.code, 1 if mode == "scan" else 0)   # the free scan's gate / report only
                    self.assertIn("has not been set up for sale yet", p.summary)
                    if name:
                        self.assertEqual(self.fake.count(F.key(name)), 0)
        self.assertEqual(self.store, {})

    def test_on_licence_loss_fail_does_not_apply(self):
        p = self.run_pipe(files=CLEAN_TREE, name="unconf-fail", configured=False, on_licence_loss="fail")
        self.assertEqual((p.code, p.licence_json["state"]), (0, "FREE_UNCONFIGURED"))

    def test_scan_step_cannot_be_talked_into_paid(self):
        # --tier paid against a free licence.json (RG J-38): free, a note, no SARIF / JUnit
        def force(p):
            p.outputs["licence"]["tier"] = "paid"
        p = self.run_pipe(name="unconf-force", configured=False, before_scan=force)
        self.assertEqual((p.tier_arg, p.scan_out["sarif-path"], self.paid_files(p)), ("paid", "", []))
        self.assertIn("the tier given (paid) is not the licence state's (FREE\\_UNCONFIGURED); the run is free",
                      p.summary)
        self.assertIn("Reason: the licence state could not be used (see the licence step notes below)", p.summary)
        self.assertIn("(free tier)", p.summary)

    def test_licence_step_failure_stays_unconfigured(self):
        with mock.patch.object(licence, "run", side_effect=RuntimeError("boom " + F.key("unconf-boom"))):
            p = self.run_pipe(name="unconf-boom", configured=False)
        self.assertEqual((p.licence_json["state"], p.outputs["licence"]["tier"]), ("FREE_UNCONFIGURED", "free"))
        self.assertIn("licence: the licence step failed (RuntimeError)", p.summary)
        self.assertNotIn("boom", p.summary + json.dumps(p.outputs) + "".join(p.logs.values()))


# ------------------------------------------------------------------------------------------------ states
class StatesThroughTheScan(Base):
    """Configured build, fake server: each state's tier, outputs, exit code and band."""

    PAID_ROWS = (
        ("st-verified", ("200", F.FAR_EXPIRY), "PAID_VERIFIED", None),
        ("st-unverified-net", ("lockout", 60), "PAID_UNVERIFIED", "no_answer"),
        ("st-unverified-side", ("status", 422), "PAID_UNVERIFIED", "action_side"),
        ("st-grace", ("200", now_plus(-3)), "PAID_EXPIRY_GRACE", None),
    )
    FREE_ROWS = (
        (None, None, "FREE_NO_KEY"),
        ("st-invalid", ("404",), "FREE_INVALID"),
        ("st-expired", ("200", now_plus(-30)), "FREE_EXPIRED"),
    )

    def test_paid_states_write_sarif_and_junit(self):
        for name, behaviour, state, cause in self.PAID_ROWS:
            with self.subTest(state=state, cause=cause):
                p = self.run_pipe(name=name, behaviour=behaviour)
                self.assertEqual((p.licence_json["state"], p.licence_json["unverified_cause"]), (state, cause))
                self.assertEqual((p.outputs["licence"]["tier"], p.scan_out["licence-state"]), ("paid", state))
                self.assertEqual(p.code, 1)                                     # the scan's gate, as in free
                self.assertEqual(self.paid_files(p), [sarif.FILE_NAME, junit.FILE_NAME])
                self.assertEqual(p.scan_out["sarif-path"], os.path.join(p.out_dir, sarif.FILE_NAME))
                self.assertEqual(p.scan_out["junit-path"], os.path.join(p.out_dir, junit.FILE_NAME))
                with open(p.scan_out["sarif-path"], encoding="utf-8") as fh:
                    doc = json.load(fh)
                self.assertEqual((doc["version"], len(doc["runs"][0]["results"])), ("2.1.0", 1))
                root = ET.parse(p.scan_out["junit-path"]).getroot()
                self.assertEqual(root.get("failures"), "1")
                self.assertIn("(paid tier)", p.summary)
                self.assertIn("SARIF 2.1.0: ", p.summary)
                if state == "PAID_UNVERIFIED":
                    self.assertIn("could not verify the licence key, so this run was treated as paid (fail-open)",
                                  p.summary)
                    self.assertIn(render.UNVERIFIED_CAUSE[cause], p.summary)
                    self.assertTrue(any("could not verify the licence key (%s)" % render.UNVERIFIED_CAUSE[cause]
                                        in a for a in p.annotations()))
                if state == "PAID_EXPIRY_GRACE":
                    self.assertIn("grace period", p.summary)

    def test_paid_outputs_are_the_t3_conversions_of_the_verdicts(self):
        p = self.run_pipe(name="st-verified-bytes", behaviour=("200", F.FAR_EXPIRY))
        targets = []
        for i, rp in enumerate(p.reports()):
            with open(rp, encoding="utf-8") as fh:
                targets.append({"name": "compose.yaml", "files": ["compose.yaml", "compose.override.yaml"],
                                "verdict": json.load(fh)})
        with open(p.scan_out["sarif-path"], "rb") as fh:
            self.assertEqual(fh.read(), sarif.render(targets, p.ws, ""))
        with open(p.scan_out["junit-path"], "rb") as fh:
            self.assertEqual(fh.read(), junit.render(targets, p.ws, ""))

    def test_free_states_write_neither(self):
        for name, behaviour, state in self.FREE_ROWS:
            with self.subTest(state=state):
                p = self.run_pipe(name=name, behaviour=behaviour)
                self.assertEqual((p.licence_json["state"], p.outputs["licence"]["tier"]), (state, "free"))
                self.assertEqual((p.code, p.scan_out["exit-code"]), (1, "1"))  # the free scan's gate is unchanged
                self.assertEqual((p.scan_out["sarif-path"], p.scan_out["junit-path"], self.paid_files(p)),
                                 ("", "", []))
                self.assertIn("(free tier)", p.summary)
                self.assertIn(render.FREE_REASON[state], p.summary)
                if state in ("FREE_INVALID", "FREE_EXPIRED"):
                    self.assertTrue(any(a.startswith("::warning title=IsoCheck licence::IsoCheck ran in the free "
                                                     "tier") for a in p.annotations()))

    def test_verdicts_are_the_same_bytes_in_every_state(self):
        # I-1 / I-2: the verdict JSON does not depend on the tier or the state and holds no licence information
        seen = set()
        for name, behaviour in ((None, None), ("same-404", ("404",)), ("same-200", ("200", F.FAR_EXPIRY)),
                                ("same-422", ("status", 422))):
            p = self.run_pipe(name=name, behaviour=behaviour)
            for rp in p.reports():
                with open(rp, "rb") as fh:
                    b = fh.read()
                seen.add(b)
                for word in (b"licence", b"license", b"PAID_", b"FREE_", b"tier"):
                    self.assertNotIn(word, b)
        self.assertEqual(len(seen), 1)

    def test_expiry_notice(self):
        p = self.run_pipe(name="st-notice", behaviour=("200", now_plus(10)))
        self.assertEqual(p.licence_json["state"], "PAID_VERIFIED")
        self.assertIn("**The IsoCheck licence expires on %s**" % now_plus(10)[:10], p.summary)

    def test_stale_paid_files_are_removed_by_a_free_run(self):
        store = {}
        p = self.run_pipe(name="stale-paid", behaviour=("200", F.FAR_EXPIRY), store=store)
        out = p.out_dir
        self.assertEqual(self.paid_files(p), [sarif.FILE_NAME, junit.FILE_NAME])
        # the same out-dir contents, now free (FREE_INVALID). Action fix (ACTION-AUDIT.md A-5): an out-dir must be in
        # the run's workspace or RUNNER_TEMP, so the free run gets the paid run's files in its own default out-dir
        # (before: out-dir=<the paid run's RUNNER_TEMP>/isocheck-out, now an input error; FreeRunOutDir below).
        self.fake.behaviours[F.key("stale-free")] = ("404",)
        seeded = []

        def seed(q):
            shutil.copytree(out, q.out_dir_default())
            seeded.extend(sorted(os.listdir(q.out_dir_default())))
        q = Pipeline(self.fake, store, FINDING_TREE, key=F.key("stale-free")).run(before_scan=seed)
        self.assertEqual(seeded, [sarif.FILE_NAME, junit.FILE_NAME, "reports"])
        self.assertEqual((q.licence_json["state"], sorted(os.listdir(q.out_dir))), ("FREE_INVALID", ["reports"]))

    def test_out_dir_of_another_run_is_an_input_error(self):
        """A-5: an absolute out-dir outside the workspace and RUNNER_TEMP is an input error; nothing there changes."""
        store = {}
        p = self.run_pipe(name="stale-paid-2", behaviour=("200", F.FAR_EXPIRY), store=store)
        self.fake.behaviours[F.key("stale-free-2")] = ("404",)
        q = Pipeline(self.fake, store, FINDING_TREE, key=F.key("stale-free-2"), out_dir=p.out_dir).run()
        self.assertEqual(q.code, 2)
        self.assertIn("outside the workspace and RUNNER_TEMP", q.logs["scan"])
        self.assertEqual(sorted(os.listdir(p.out_dir)), [sarif.FILE_NAME, junit.FILE_NAME, "reports"])


# ------------------------------------------------------------------------------------------------ §9.3
class LicenceLossAndModes(Base):
    def test_on_licence_loss_fail(self):
        rows = (
            # name, behaviour, files, extra inputs, expected exit
            ("loss-inv-clean", ("404",), CLEAN_TREE, {}, 1),
            ("loss-inv-finding", ("404",), FINDING_TREE, {}, 1),
            ("loss-exp-clean", ("200", now_plus(-30)), CLEAN_TREE, {}, 1),
            ("loss-inv-input", ("404",), CLEAN_TREE, {"targets": "x: missing.yaml\n"}, 2),
            ("loss-inv-diff", ("404",), FINDING_TREE, {"mode": "diff"}, 1),
            ("loss-inv-org", ("404",), FINDING_TREE, {"mode": "org"}, 1),
            (None, None, CLEAN_TREE, {}, 0),                                   # FREE_NO_KEY is not a loss
            ("loss-grace", ("200", now_plus(-3)), CLEAN_TREE, {}, 0),          # still paid
            ("loss-unverified", ("status", 503), CLEAN_TREE, {}, 0),           # fail-open: still paid
        )
        for name, behaviour, files, extra, want in rows:
            with self.subTest(name=name):
                p = self.run_pipe(files=files, name=name, behaviour=behaviour, on_licence_loss="fail", **extra)
                self.assertEqual(p.code, want)
                lost = p.licence_json["state"] in ("FREE_INVALID", "FREE_EXPIRED")
                self.assertEqual("`on-licence-loss: fail` is set and the licence is no longer usable" in p.summary,
                                 lost)
                self.assertEqual(any(a.startswith("::error title=IsoCheck licence::") for a in p.annotations()),
                                 lost)
                # the default (free) never turns the loss into a failure
                q = self.run_pipe(files=files, name=name, **extra)
                self.assertEqual(q.code, {"loss-inv-finding": 1, "loss-inv-input": 2}.get(name, 0))

    def test_diff_falls_back_to_a_report_only_scan_of_head(self):
        for name, behaviour in ((None, None), ("diff-inv", ("404",)), ("diff-unconf", None)):
            with self.subTest(name=name):
                p = self.run_pipe(files=FINDING_TREE, base_files=CLEAN_TREE, name=name, behaviour=behaviour,
                                  mode="diff", configured=name != "diff-unconf")
                self.assertEqual(p.outputs["licence"]["tier"], "free")
                self.assertEqual((p.code, p.scan_out["exit-code"], p.scan_out["finding-count"]), (0, "1", "1"))
                with open(p.reports()[0], encoding="utf-8") as fh:   # the head tree was scanned, the base was not
                    self.assertEqual(json.load(fh)["overall"], "FINDING")
                self.assertIn("report-only scan of the head working tree", p.summary)
                self.assertIn(render.DIFF_FALLBACK_WHY, p.summary)
                self.assertEqual(self.paid_files(p), [])
        p = self.run_pipe(files=FINDING_TREE, base_files=CLEAN_TREE, mode="diff", targets="x: missing.yaml\n")
        self.assertEqual(p.code, 2)                                   # input errors only

    def test_org_falls_back_to_the_working_tree(self):
        p = self.run_pipe(files=FINDING_TREE, mode="org", repos="a\nb\n")
        self.assertEqual((p.code, p.scan_out["finding-count"]), (0, "1"))
        self.assertIn("report-only scan of the working tree only", p.summary)
        p = self.run_pipe(files=FINDING_TREE, mode="org", targets="x: missing.yaml\n")
        self.assertEqual(p.code, 2)

    def test_paid_org_is_the_real_org(self):
        # T-7 built the paid org (tests/test_t7_org.py): through the whole pipeline, the licence step's paid tier
        # runs the repositories listed, writes isocheck-org.json, and reports only by default
        p = self.run_pipe(files={"repos/a/" + k: v for k, v in FINDING_TREE.items()}, name="paid-org",
                          behaviour=("200", F.FAR_EXPIRY), mode="org", repos="repos/a\nrepos/missing\n")
        self.assertEqual((p.outputs["licence"]["tier"], p.code, p.scan_out["gate"]), ("paid", 0, "pass"))
        self.assertTrue(p.scan_out["org-path"].endswith("isocheck-org.json"))
        with open(p.scan_out["org-path"], encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(([r["name"] for r in doc["repos"]], [(s["name"], s["reason"]) for s in doc["skipped"]]),
                         (["repos/a"], [("repos/missing", "not-a-directory")]))
        self.assertEqual(p.scan_out["sarif-path"], "")
        self.assertNotIn("is not built yet", p.summary)
        f = self.run_pipe(files={"repos/a/" + k: v for k, v in FINDING_TREE.items()}, name="paid-org",
                          behaviour=("200", F.FAR_EXPIRY), mode="org", repos="repos/a\n", fail_on="finding")
        self.assertEqual((f.code, f.scan_out["gate"]), (1, "fail"))

    def test_fork_pull_request_is_free(self):
        k = "fork-valid"
        self.fake.behaviours[F.key(k)] = ("200", F.FAR_EXPIRY)
        p = self.run_pipe(name=k, head_repo="someone/fork", on_licence_loss="fail")
        self.assertEqual((p.licence_json["state"], p.outputs["licence"]["tier"]), ("FREE_NO_KEY", "free"))
        self.assertEqual(p.outputs["licence-prep"]["cache-key"], "")
        self.assertEqual(self.fake.count(F.key(k)), 0)
        self.assertIn("it is for a pull request from a fork (someone/fork)", p.summary)
        self.assertEqual((p.code, self.paid_files(p)), (1, []))     # the free scan's gate; not a licence loss
        p = self.run_pipe(name=k, head_repo="someone/fork", mode="diff", base_files=CLEAN_TREE)
        self.assertEqual(p.code, 0)
        # a pull request from the same repository keeps its key
        p = self.run_pipe(name=k, head_repo=REPO)
        self.assertEqual(p.licence_json["state"], "PAID_VERIFIED")


# ------------------------------------------------------------------------------------------------ once per run
class OneVerificationPerRun(Base):
    def test_once_per_run_in_every_mode_then_the_cache(self):
        for mode in ("scan", "diff", "org"):
            with self.subTest(mode=mode):
                store = {}
                k = "once-" + mode
                extra = {"base_files": CLEAN_TREE} if mode == "diff" else {}
                p = self.run_pipe(name=k, behaviour=("200", F.FAR_EXPIRY), mode=mode, store=store, **extra)
                self.assertEqual((p.licence_json["state"], self.fake.count(F.key(k))), ("PAID_VERIFIED", 1))
                self.assertEqual(len(store), 1)
                p = self.run_pipe(name=k, mode=mode, store=store, **extra)
                self.assertEqual((p.licence_json["state"], self.fake.count(F.key(k))), ("PAID_CACHED", 1))
                self.assertIn("(from the licence cache)", p.summary)

    def test_licence_step_failure_fails_open_when_configured(self):
        with mock.patch.object(licence, "run", side_effect=RuntimeError("boom")):
            p = self.run_pipe(name="boom-configured")
        self.assertEqual((p.licence_json["state"], p.licence_json["unverified_cause"], p.outputs["licence"]["tier"]),
                         ("PAID_UNVERIFIED", "action_side", "paid"))
        self.assertEqual(self.paid_files(p), [sarif.FILE_NAME, junit.FILE_NAME])
        with mock.patch.object(licence, "run", side_effect=RuntimeError("boom")):
            p = self.run_pipe(name=None)
        self.assertEqual(p.licence_json["state"], "FREE_NO_KEY")

    def test_scan_without_a_matching_licence_state_is_free(self):
        # the entry's own guard (not only resolve_tier): a paid tier needs a paid licence-state document
        for lic in (None, LS.free_no_key(), LS.free_unconfigured()):
            with self.subTest(state=lic and lic["state"]):
                p = Pipeline(self.fake, {}, FINDING_TREE)
                env = p.env("scan", IC_ANALYZED_AT=AT)
                with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()):
                    code, run = entry.scan(env, tier="paid", lic=lic)
                self.assertEqual((run["tier"], run["paid_outputs"], code), ("free", {}, 1))
                self.assertFalse(os.path.exists(os.path.join(p.rt, entry.OUT_DIR_DEFAULT, sarif.FILE_NAME)))

    def test_missing_or_bad_licence_json_is_free(self):
        def remove(p):
            os.remove(os.path.join(p.work, LS.FILENAME))
        p = self.run_pipe(name="lj-missing", behaviour=("200", F.FAR_EXPIRY), before_scan=remove)
        self.assertEqual((p.tier_arg, p.scan_out["licence-state"], self.paid_files(p)), ("paid", "", []))
        self.assertIn("the licence step did not run (no licence.json); the run is free", p.summary)

        def corrupt(p):
            with open(os.path.join(p.work, LS.FILENAME), "w") as fh:
                fh.write('{"schema": "isocheck.licence-state/v1", "state": "PAID_FOREVER"}')
        p = self.run_pipe(name="lj-bad", behaviour=("200", F.FAR_EXPIRY), before_scan=corrupt)
        self.assertEqual((p.scan_out["licence-state"], self.paid_files(p)), ("", []))
        self.assertIn("licence.json could not be read; the run is free", p.summary)


# ------------------------------------------------------------------------------------------------ action.yml
class ActionYml(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import yaml
        except ImportError:
            raise unittest.SkipTest("PyYAML not installed for the test interpreter")
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            cls.doc = yaml.safe_load(fh)
        cls.steps = {s["id"]: s for s in cls.doc["runs"]["steps"]}

    def test_key_reaches_the_licence_steps_only(self):
        for sid, s in self.steps.items():
            text = json.dumps(s)
            has = "inputs.licence-key }}" in text
            self.assertEqual(has, sid in ("licence-prep", "licence"), sid)
            if sid == "scan":
                self.assertEqual(s["env"]["IC_LICENCE_KEY_GIVEN"], "${{ inputs.licence-key != '' }}")
                self.assertNotIn("IC_LICENCE_KEY", s["env"])

    def test_wiring(self):
        st = self.steps
        self.assertEqual(st["scan"]["env"]["IC_TIER"], "${{ steps.licence.outputs.tier }}")
        self.assertEqual(st["scan"]["env"]["IC_ON_LICENCE_LOSS"], "${{ inputs.on-licence-loss }}")
        self.assertEqual(st["cache-restore"]["if"], "${{ steps.licence-prep.outputs.cache-key != '' }}")
        self.assertEqual(st["cache-save"]["if"], "${{ steps.licence.outputs.cache-save == 'true' }}")
        for sid in ("cache-restore", "cache-save"):
            self.assertRegex(st[sid]["uses"], r"^actions/cache/(restore|save)@[0-9a-f]{40}$")
        self.assertEqual(st["cleanup"]["if"], "${{ always() && steps.init.outputs.work != '' }}")
        self.assertIn('mktemp -d "${RUNNER_TEMP:?}/%sXXXXXXXX"' % entry.WORK_PREFIX, st["init"]["run"])
        for sid in ("licence-prep", "licence", "scan"):
            for v in ("IC_REPOSITORY", "IC_PR_HEAD_REPO"):
                self.assertIn(v, st[sid]["env"], sid)
        for k in self.doc["outputs"]:
            self.assertIn("steps.scan.outputs.%s" % k, self.doc["outputs"][k]["value"])
        self.assertEqual(entry.LICENCE_CACHE_DIRNAME, licence.CACHE_DIRNAME)


# ------------------------------------------------------------------------------------------------ processes
class Processes(unittest.TestCase):
    def test_scan_step_loads_no_network_module(self):
        code = ("import sys; import wrapper.__main__; print(sorted(m for m in sys.modules if m in "
                "('socket', 'ssl', 'http.client', 'urllib.request', 'wrapper.polar', 'wrapper.licence', "
                "'wrapper.licence_config', 'wrapper.licence_verify')))")
        p = subprocess.run([PY, "-E", "-s", "-B", "-c", code], cwd=ACTION, stdout=subprocess.PIPE, text=True)
        self.assertEqual(p.stdout.strip(), "[]")

    @classmethod
    def setUpClass(cls):
        F.RELEASE[0] = threading.Event()
        cls.fake = F.FakePolar()

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def licence_steps(self, root, k):
        """licence-prep and licence as action.yml runs them (python -m wrapper, its environment), in root."""
        rt = tempfile.mkdtemp(dir=_TMP["root"])
        work = tempfile.mkdtemp(prefix=entry.WORK_PREFIX, dir=rt)
        outs, cache = {}, {}
        for cmd in ("licence-prep", "licence"):
            out = os.path.join(rt, cmd + ".txt")
            env = {"PATH": os.environ.get("PATH", ""), "RUNNER_TEMP": rt, "GITHUB_OUTPUT": out,
                   "IC_LICENCE_KEY": k, "IC_REPOSITORY": REPO}
            if cmd == "licence":
                env.update(IC_CACHE_PATH=cache.get("cache-path", ""), IC_CACHE_HIT="false" if cache.get("cache-key")
                           else "")
            p = subprocess.run([PY, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper", cmd, "--work", work], cwd=root,
                               env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))
            outs[cmd] = parse_outputs(out)
            if cmd == "licence-prep":
                cache = outs[cmd]
            self.assertNotIn(k.encode(), read_bytes(out))
        with open(os.path.join(work, LS.FILENAME), encoding="utf-8") as fh:
            outs["licence.json"] = json.load(fh)
        return rt, work, outs

    def test_commands_as_action_yml_runs_them(self):
        # an unconfigured build (a copy, identifiers None), real processes: licence-prep / licence with a key ->
        # FREE_UNCONFIGURED, nothing sent; cleanup removes the work directory only
        root = action_copy(tempfile.mkdtemp(dir=_TMP["root"]), self.fake.base, unset=True)
        k = F.key("process")
        self.fake.behaviours[k] = ("200", F.FAR_EXPIRY)      # would open paid if it were ever asked
        before = len(self.fake.requests)
        rt, work, outs = self.licence_steps(root, k)
        self.assertEqual(outs["licence-prep"], {"cache-key": "", "cache-restore-prefix": "", "cache-path": ""})
        self.assertEqual(outs["licence"], {"tier": "free", "cache-save": "false"})
        self.assertEqual(outs["licence.json"], LS.free_unconfigured())
        self.assertEqual(len(self.fake.requests), before)
        other = tempfile.mkdtemp(prefix="not-isocheck.", dir=rt)
        for w in (work, other):
            p = subprocess.run([PY, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper", "cleanup", "--work", w], cwd=root,
                               env={"PATH": os.environ.get("PATH", ""), "RUNNER_TEMP": rt})
            self.assertEqual(p.returncode, 0)
        self.assertEqual((os.path.exists(work), os.path.exists(other)), (False, True))

    def test_shipped_identifiers_reach_the_server(self):
        # T-11: the shipped identifiers (a copy whose base URL is the fake server, identifiers as shipped), real
        # processes: a key the fake server knows under exactly those identifiers -> PAID_VERIFIED, one request
        # carrying them; an unknown key -> FREE_INVALID
        root = action_copy(tempfile.mkdtemp(dir=_TMP["root"]), self.fake.base, unset=False)
        ref = licence_config.provider_ref()
        good, unknown = F.key("process-t11"), F.key("process-t11-unknown")
        self.fake.registry = {good: (ref["organization_id"], ref["benefit_id"])}
        self.fake.behaviours[good] = ("200", F.FAR_EXPIRY)
        try:
            for k, state, tier, n in ((good, "PAID_VERIFIED", "paid", 1), (unknown, "FREE_INVALID", "free", 1)):
                with self.subTest(state=state):
                    rt, work, outs = self.licence_steps(root, k)
                    self.assertTrue(outs["licence-prep"]["cache-key"].startswith("isocheck-lic-v1-"))
                    self.assertEqual(outs["licence"]["tier"], tier)
                    self.assertEqual(outs["licence.json"]["state"], state)
                    sent = [r for r in self.fake.requests if r.get("key") == k]
                    self.assertEqual(len(sent), n)
                    self.assertEqual(sent[0]["sent"], ref)
        finally:
            self.fake.registry = None


class ZZNoKeyAnywhere(unittest.TestCase):
    """Last: no file written under this module's temporary root (work directories before cleanup are checked by the
    licence.json reads above; summaries, outputs, reports, SARIF, JUnit, cache records) holds the key sentinel."""

    def test_zz_no_key_anywhere(self):
        hits, n = [], 0
        for dp, dns, fns in os.walk(_TMP["root"]):
            for name in dns + fns:
                if F.SENTINEL in name:
                    hits.append(os.path.join(dp, name))
            for name in fns:
                n += 1
                with open(os.path.join(dp, name), "rb") as fh:
                    b = fh.read()
                for s in (F.SENTINEL, F.EMAIL, F.CUSTOMER_NAME):
                    if s.encode() in b:
                        hits.append((os.path.join(dp, name), s))
        self.assertGreater(n, 0)
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
