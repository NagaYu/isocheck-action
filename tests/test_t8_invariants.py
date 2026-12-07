"""T-8 tests (BUSINESS-PHASE1-DESIGN.md §2.2 I-1 to I-4, §2.3, §14 T-8, §15.1 U-5): the invariants, in every mode,
including the ways they could break. No new behaviour is tested here; nothing in wrapper/ or vendor/ is changed.

  python3 -B -m unittest discover -s action/tests -v

* PublicCli: I-1's reference is the public CLI, `python -m isocheck <files> --json --analyzed-at D --fail-severity L
  --snapshots <vendored snapshots>` at the tree root. Until v1.1.0 is released (T-13) the public CLI is the
  exception commit (vendor/MANIFEST.json source.commit): its isocheck/ is read from the development repository with
  `git archive` into a temporary directory (not vendor/), with the vendored PyYAML 6.0.3 beside it. Without git or
  the commit these tests skip with a reason (the T-2 / T-6 / T-7 tests compare with the vendored copy instead).
* I1Modes: one workspace of mixed targets (Compose with its override, a devcontainer whose firewall makes S3
  INDETERMINATE, a Dockerfile bound to a vendor snapshot, a marked Compose file, an unparsable file, a missing
  file) run through `wrapper scan` in-process in every licence state, with and without a key, from a fork, and in
  the modes scan / diff (both sides) / org (each repository) and their free fallbacks: every verdict JSON is the
  public CLI's stdout, byte for byte, and one target in one tree gives the same bytes in every mode. Then the
  whole action.yml pipeline (licence step against the fake Polar server, tests/polar_fake.py) with valid, invalid,
  rejected, unreachable and blocked-network licence checks in each mode.
* NetworkBlocked (macOS sandbox-exec; skipped elsewhere): the action steps as real processes, once normally and once
  with every network operation denied by the operating system: the same files, summary and outputs.
* Shadowing (I-4): planted `yaml.py`, `yaml/`, `isocheck/`, stdlib-named modules, sitecustomize and a `snapshots/`
  that would change the verdict, in diff's base and head trees and in org's repositories: nothing planted is
  imported and the documents are the clean trees' bytes. The `-I` launch the design names as an alternative
  (§2.3 (2)) is measured, not adopted.
* Clock (I-4): the detector runs with a shifted wall clock (time.time, date.today, datetime.now...) that records
  every read, and under far-apart time zones: no read, same bytes. The scan step's process reads the clock only for
  the default of analyzed-at; with analyzed-at given and the clock moved, every output is the same.
* NoLicenceInLicensedOutputs (I-2) and Derived (I-3): no licence information in a verdict, the diff or the
  aggregate, whatever the licence state; SARIF, JUnit, the summary's verdict part, the annotations, the diff, the
  aggregate and the gates are rebuilt from the verdict files on disk and the settings alone, byte for byte; the
  gate settings change the gate only.
* CrossVersion (U-5): when other Python versions (3.10 to 3.13) are on PATH, the detector's bytes on the development
  bench and the wrapper's documents agree across them (the full measurement is
  reports/business-phase2-8/cross_version.py).
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
DEV_REPO = os.path.dirname(ACTION)
sys.dont_write_bytecode = True
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)

import polar_fake as F  # noqa: E402
import test_t2_scan as T2  # noqa: E402
import test_t5_wiring as T5  # noqa: E402
import test_t6_diff as T6  # noqa: E402
from wrapper import __main__ as entry  # noqa: E402
from wrapper import (diff, exitcode, junit, launcher, licence_config, licence_state as LS, org, render,  # noqa: E402
                     sarif)

AT, PY, VENDOR, BENCH = T2.AT, T2.PY, T2.VENDOR, T2.BENCH
LATER = "2031-06-30"                        # a clock far from AT
SANDBOX = "/usr/bin/sandbox-exec"
DENY_NETWORK = "(version 1)(allow default)(deny network*)"
_TMP = {"root": None, "public": None, "public_skip": None}


def setUpModule():
    _TMP["root"] = tempfile.mkdtemp(prefix="ic-t8-")
    T5.setUpModule()
    T6.setUpModule()
    _TMP["public"], _TMP["public_skip"] = _build_public_cli(os.path.join(_TMP["root"], "public-cli"))


def tearDownModule():
    shutil.rmtree(_TMP["root"], ignore_errors=True)
    T5.tearDownModule()
    T6.tearDownModule()


def read(p):
    with open(p, "rb") as fh:
        return fh.read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------------------------- the public CLI
def _build_public_cli(dst):
    """(directory, None) or (None, reason): the exception commit's isocheck/ (git archive) + the vendored yaml/."""
    try:
        with open(os.path.join(VENDOR, "MANIFEST.json"), encoding="utf-8") as fh:
            commit = json.load(fh)["source"]["commit"]
    except (OSError, ValueError, KeyError) as e:
        return None, "vendor/MANIFEST.json has no source commit (%s)" % type(e).__name__
    if not commit or shutil.which("git") is None or not os.path.isdir(os.path.join(DEV_REPO, ".git")):
        return None, "the development repository (git) is not available"
    os.makedirs(dst)
    arch = subprocess.run(["git", "-C", DEV_REPO, "archive", "--format=tar", commit, "isocheck"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if arch.returncode != 0:
        return None, "git archive %s failed: %s" % (commit[:8], arch.stderr.decode(errors="replace").strip())
    x = subprocess.run(["tar", "-x", "-C", dst], input=arch.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if x.returncode != 0:
        return None, "tar failed"
    shutil.copytree(os.path.join(VENDOR, "yaml"), os.path.join(dst, "yaml"))
    return dst, None


def public_cli(tree, files, at=AT, sev="High", seed=None):
    """(exit code, stdout): the public CLI at the tree root (`python -m isocheck`), with the vendored snapshots."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": _TMP["public"]}
    if seed is not None:
        env["PYTHONHASHSEED"] = str(seed)
    p = subprocess.run([PY, "-B", "-m", "isocheck"] + list(files)
                       + ["--json", "--analyzed-at", at, "--fail-severity", sev,
                          "--snapshots", os.path.join(VENDOR, "snapshots")],
                       cwd=tree, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout


class NeedsPublicCli(unittest.TestCase):
    def setUp(self):
        if _TMP["public"] is None:
            self.skipTest(_TMP["public_skip"])


# --------------------------------------------------------------------------------------------- inputs
def bench_files(rel):
    T2.need_bench()
    d = os.path.join(BENCH, *rel.split("/"))
    out = {}
    for f in sorted(os.listdir(d)):
        if f != "meta.json":
            with open(os.path.join(d, f), encoding="utf-8") as fh:
                out[f] = fh.read()
    return out


def under(prefix, files):
    return {prefix + "/" + k: v for k, v in files.items()}


def mixed_tree():
    """Targets of every kind of result: FINDING (exit 1), INDETERMINATE only (exit 3), snapshot-bound, PASS, and
    two input errors (an unparsable file, a missing file)."""
    t = {}
    t.update(under("stack", bench_files("compose/c-comp-s3-regression")))   # composition regression, S3 FINDING
    t.update(under("fw", bench_files("devcontainer/dc-a1-firewall-shape")))  # lifecycle firewall -> INDETERMINATE
    t.update(under("sb", bench_files("dockerfile/df-a1-sandbox-template")))  # bound to the docker-sandboxes snapshot
    t.update(under("env", bench_files("compose/c-s2-env")))                  # S2 FINDING
    t["marked/compose.yaml"] = T6.MARKED                                     # x-isocheck vendor marker
    t["ok/compose.yaml"] = "services:\n  agent:\n    image: alpine\n    user: \"1000\"\n    network_mode: none\n"
    t["broken.yaml"] = "services: [\n"
    return t


MIXED_TARGETS = ("stack: stack/compose.yaml stack/compose.override.yaml\nfw: fw/devcontainer.json\n"
                 "sb: sb/Dockerfile\nenv: env/compose.yaml\nmarked: marked/compose.yaml\nok: ok/compose.yaml\n"
                 "broken: broken.yaml\nmissing: nope.yaml\n")


def base_tree():
    """The diff's base: the override not there yet, a privileged marked file, the env target unchanged."""
    t = mixed_tree()
    del t["stack/compose.override.yaml"]
    t["marked/compose.yaml"] = T6.MARKED.replace("network_mode: bridge", "privileged: true")
    t["ok/compose.yaml"] = T6.BLOCKED
    return t


PAID_DOCS = {
    "PAID_VERIFIED": LS.make("PAID_VERIFIED", expires_at="2098-07-06T05:04:03Z", key_hash_prefix="c0ffee42"),
    "PAID_CACHED": LS.make("PAID_CACHED", expires_at="2097-01-02T03:04:05Z", key_hash_prefix="badc0de1"),
    "PAID_EXPIRY_GRACE": LS.make("PAID_EXPIRY_GRACE", expires_at="2026-12-01T00:00:00Z",
                                 key_hash_prefix="0ddba115"),
    "PAID_UNVERIFIED": LS.make("PAID_UNVERIFIED", unverified_cause="no_answer"),
}
FREE_DOCS = {
    "FREE_UNCONFIGURED": LS.free_unconfigured(),
    "FREE_NO_KEY": LS.free_no_key(),
    "FREE_INVALID": LS.make("FREE_INVALID", key_hash_prefix="deadbeef"),
    "FREE_EXPIRED": LS.make("FREE_EXPIRED", expires_at="2025-01-01T00:00:00Z", key_hash_prefix="feedface"),
}
ALL_DOCS = dict(PAID_DOCS, **FREE_DOCS)
LICENCE_WORDS = [b"licence", b"license", b"Licence", b"License", b"PAID_", b"FREE_", b"polar", b"Polar",
                 b"benefit", b"organization_id", b"key_hash", b"tier", b"expires", b"unverified"] + \
                [d[k].encode() for d in ALL_DOCS.values() for k in ("key_hash_prefix", "expires_at") if d.get(k)]


# --------------------------------------------------------------------------------------------- one run
class Run(object):
    """One `wrapper scan` in-process (the scan step): trees {subdir or "": {path: text}} under a fresh workspace."""

    def __init__(self, trees, inputs, tier="free", lic=None, clock=lambda: AT, python=None, root=None):
        self.tmp = root or tempfile.mkdtemp(dir=_TMP["root"])
        self.ws, self.rt = os.path.join(self.tmp, "ws"), os.path.join(self.tmp, "rt")
        os.makedirs(self.ws, exist_ok=True)
        os.makedirs(self.rt, exist_ok=True)
        for sub, files in trees.items():
            T2.write_tree(os.path.join(self.ws, *sub.split("/")) if sub else self.ws, files)
        self.env = {"GITHUB_WORKSPACE": self.ws, "RUNNER_TEMP": self.rt,
                    "GITHUB_OUTPUT": os.path.join(self.tmp, "output.txt"),
                    "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "summary.md"), "PATH": os.environ.get("PATH", "")}
        self.env.update({"IC_" + k.upper(): v for k, v in inputs.items()})
        self.tier, self.lic, self.clock, self.python = tier, lic, clock, python or PY

    def run(self):
        for p in (self.env["GITHUB_OUTPUT"], self.env["GITHUB_STEP_SUMMARY"]):
            if os.path.exists(p):
                os.remove(p)
        buf = io.StringIO()
        gh_env = {k: self.env[k] for k in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
        with contextlib.redirect_stdout(buf), mock.patch.dict(os.environ, gh_env):
            self.code, self.rec = entry.scan(self.env, clock=self.clock, python=self.python, tier=self.tier,
                                             lic=self.lic)
        self.log = buf.getvalue()
        self.outputs = T2.parse_outputs(self.env["GITHUB_OUTPUT"])
        self.summary = read(self.env["GITHUB_STEP_SUMMARY"]).decode("utf-8")
        self.out = os.path.join(self.rt, entry.OUT_DIR_DEFAULT)
        return self

    def files(self):
        """Every file in out-dir: {relative path: bytes}."""
        got = {}
        for dp, dns, fns in os.walk(self.out):
            for f in fns:
                q = os.path.join(dp, f)
                got[os.path.relpath(q, self.out).replace(os.sep, "/")] = read(q)
        return got

    def sides(self):
        """[(label, tree, target record)] for every target of every tree the run scanned."""
        r = self.rec
        if r["org_on"]:
            return [("repo " + t["repo"], os.path.join(self.ws, *t["repo"].split("/")), t) for t in r["org_targets"]]
        out = [("head" if r["diff_on"] else "scan", r["tree"], t) for t in r["targets"]]
        if r["diff_on"]:
            out += [("base", r["base"]["tree"], t) for t in r["base"]["targets"]]
        return out

    def annotations(self):
        return [l for l in self.log.splitlines() if l.startswith(("::error", "::warning", "::notice"))]


def run(trees, tier="free", lic=None, _env=None, **inputs):
    inputs.setdefault("analyzed_at", AT)
    if lic is None:
        lic = FREE_DOCS["FREE_UNCONFIGURED"] if tier == "free" else PAID_DOCS["PAID_VERIFIED"]
    r = Run(trees, inputs, tier=tier, lic=lic)
    r.env.update(_env or {})
    return r.run()


def tree_id(tree):
    """sha256 over the tree's files (relative path and bytes): the same tree in two places has the same id."""
    h = hashlib.sha256()
    for dp, dns, fns in os.walk(tree):
        dns.sort()
        for f in sorted(fns):
            q = os.path.join(dp, f)
            h.update(os.path.relpath(q, tree).replace(os.sep, "/").encode() + b"\0" + read(q) + b"\0")
    return h.hexdigest()


class I1Base(NeedsPublicCli):
    _cache = {}

    def reference(self, tree, files, at=AT, sev="High"):
        k = (tree_id(tree), tuple(files), at, sev)
        if k not in self._cache:
            self._cache[k] = public_cli(tree, files, at, sev)
        return self._cache[k]

    def assert_i1(self, r, at=AT, sev="High"):
        """Every target of the run: the verdict file is the public CLI's stdout; an input error is the CLI's exit 2
        with nothing on stdout. Returns {(tree id, name): bytes}."""
        seen = {}
        for label, tree, t in r.sides():
            code, out = self.reference(tree, t["files"], at, sev)
            with self.subTest(side=label, target=t["name"]):
                self.assertEqual(t["result"]["code"], code)
                if t["result"]["kind"] == "verdict":
                    self.assertEqual(read(t["report_path"]), out)
                    self.assertEqual(t["report"], out)
                    seen[(tree_id(tree), t["name"])] = out
                else:
                    self.assertEqual((t["result"]["kind"], code, out), ("input-error", 2, b""))
        return seen


# ============================================================================================ I-1, every mode
class I1Modes(I1Base):
    def test_scan_in_every_licence_state_with_and_without_a_key_and_from_a_fork(self):
        T2.need_bench()
        cases = [(st, doc, key, fork) for st, doc in sorted(ALL_DOCS.items()) for key in ("true", "false")
                 for fork in (False,)]
        cases += [("FREE_NO_KEY", FREE_DOCS["FREE_NO_KEY"], "true", True), ("none", None, "true", False)]
        seen = set()
        for st, doc, key, fork in cases:
            with self.subTest(state=st, key=key, fork=fork):
                extra = {"pr_head_repo": "someone/fork", "repository": "owner/repo"} if fork else {}
                tier = LS.mode(doc) if doc else "paid"   # "none": no licence step ran -> free whatever is asked
                r = Run({"": mixed_tree()}, dict(targets=MIXED_TARGETS, analyzed_at=AT, licence_key_given=key,
                                                 **extra), tier=tier, lic=doc).run()
                self.assertEqual(r.rec["tier"], tier if doc else "free")
                got = self.assert_i1(r)
                self.assertEqual(len(got), 6)
                seen.add(tuple(sorted(got.items())))
                self.assertEqual(r.code, 2)   # the input errors, whatever the state (§9.3: the meaning is the same)
        self.assertEqual(len(seen), 1)

    def test_diff_both_sides_and_its_free_fallback(self):
        T2.need_bench()
        trees = {"base": base_tree(), "head": mixed_tree()}
        paid = run(trees, "paid", mode="diff", base_path="base", head_path="head", targets=MIXED_TARGETS)
        got = self.assert_i1(paid)
        self.assertEqual({k[1] for k in got}, {"stack", "fw", "sb", "env", "marked", "ok"})
        self.assertEqual(len([1 for s in paid.sides() if s[0] == "base"]), 8)
        free = run(trees, "free", mode="diff", base_path="base", head_path="head", targets=MIXED_TARGETS)
        self.assertEqual((free.rec["report_only"], free.rec["diff_on"]), (True, False))
        got_free = self.assert_i1(free)
        head_id = tree_id(paid.rec["tree"])
        self.assertEqual({k: v for k, v in got.items() if k[0] == head_id}, got_free)

    def test_org_every_repository_and_its_free_fallback(self):
        T2.need_bench()
        trees = {"r/one": mixed_tree(), "r/two": base_tree(), "": {"compose.yaml": T6.PRIV}}
        paid = run(trees, "paid", mode="org", repos="r/two\nr/one\n", targets=MIXED_TARGETS)
        got = self.assert_i1(paid)
        self.assertEqual(len(got), 12)
        free = run(trees, "free", mode="org", repos="r/two\nr/one\n", targets=MIXED_TARGETS)
        self.assertEqual([s[1] for s in free.sides()], [free.ws] * 8)   # the working tree only
        self.assert_i1(free)

    def test_one_tree_gives_the_same_bytes_in_every_mode(self):
        """The same tree as the scan's tree, diff's head, diff's base and an org repository: same bytes."""
        T2.need_bench()
        t = mixed_tree()
        scan = run({"x": t}, "paid", path="x", targets=MIXED_TARGETS)
        dh = run({"base": base_tree(), "head": t}, "paid", mode="diff", base_path="base", head_path="head",
                 targets=MIXED_TARGETS)
        db = run({"base": t, "head": base_tree()}, "paid", mode="diff", base_path="base", head_path="head",
                 targets=MIXED_TARGETS)
        og = run({"a/b": t, "c": base_tree()}, "paid", mode="org", repos="c\na/b\n", targets=MIXED_TARGETS)
        tid = tree_id(scan.rec["tree"])
        per = []
        for r in (scan, dh, db, og):
            per.append({t2["name"]: read(t2["report_path"]) for lbl, tree, t2 in r.sides()
                        if tree_id(tree) == tid and t2["report_path"]})
        for p in per[1:]:
            self.assertEqual(p, per[0])
        self.assertEqual(len(per[0]), 6)

    def test_settings_that_reach_the_detector_and_those_that_do_not(self):
        """analyzed-at and fail-severity are I-1's parameters; indeterminate, on-input-error, on-error, fail-on and
        the key change nothing in a verdict."""
        T2.need_bench()
        t = {"": mixed_tree()}
        a = run(t, "paid", targets=MIXED_TARGETS)
        b = run(t, "paid", targets=MIXED_TARGETS, indeterminate="fail", on_input_error="warn", on_error="fail",
                fail_on="any-change", licence_key_given="true")
        ra = {x[2]["name"]: x[2]["report"] for x in a.sides()}
        self.assertEqual(ra, {x[2]["name"]: x[2]["report"] for x in b.sides()})
        self.assertNotEqual((a.code, b.code), (2, 2))   # on-input-error: warn did change the exit code
        for at, sev in (("2027-03-19", "High"), (AT, "Low")):
            with self.subTest(at=at, sev=sev):
                c = run(t, "paid", targets=MIXED_TARGETS, analyzed_at=at, fail_severity=sev)
                self.assert_i1(c, at, sev)
                self.assertNotEqual({x[2]["name"]: x[2]["report"] for x in c.sides()}, ra)

    def test_hash_seeds_do_not_change_the_bytes(self):
        """The launcher's -E gives each process a random hash seed; the public CLI with fixed seeds agrees."""
        T2.need_bench()
        for rel in T2.all_bench_cases()[::3]:
            d, meta = T2.bench_case(rel)
            res = launcher.run(VENDOR, d, meta["files"], AT, "High")
            for seed in (0, 1, 4242):
                with self.subTest(case=rel, seed=seed):
                    self.assertEqual(public_cli(d, meta["files"], seed=seed)[1], res["stdout"])


class I1Pipeline(T5.Base, I1Base):
    """The action.yml steps in order (tests/test_t5_wiring.py's Pipeline), with the licence step against the fake
    server: whatever the licence check gives, in every mode, the verdicts are the same bytes."""

    def setUp(self):
        I1Base.setUp(self)

    ROWS = (
        ("unconfigured, key", dict(name="t8-unconfigured", configured=False), "FREE_UNCONFIGURED"),
        ("no key", dict(), "FREE_NO_KEY"),
        ("valid", dict(name="t8-valid", behaviour=("200", F.FAR_EXPIRY)), "PAID_VERIFIED"),
        ("invalid", dict(name="t8-404", behaviour=("404",)), "FREE_INVALID"),
        ("rejected 422", dict(name="t8-422", behaviour=("status", 422)), "PAID_UNVERIFIED"),
        ("server error 503", dict(name="t8-503", behaviour=("status", 503)), "PAID_UNVERIFIED"),
    )

    def modes(self):
        return (("scan", dict(files=mixed_tree(), targets=MIXED_TARGETS)),
                ("diff", dict(files=mixed_tree(), base_files=base_tree(), mode="diff", targets=MIXED_TARGETS)),
                ("org", dict(files=dict(mixed_tree(), **dict(under("r/one", mixed_tree()),
                                                             **under("r/two", base_tree()))),
                             mode="org", repos="r/one\nr/two\n", targets=MIXED_TARGETS)))

    def collect(self, p):
        out = {}
        for rp in p.reports():
            out[os.path.relpath(rp, p.out_dir)] = read(rp)
        base = os.path.join(p.out_dir, "reports", "base")
        if os.path.isdir(base):
            for f in sorted(os.listdir(base)):
                out["reports/base/" + f] = read(os.path.join(base, f))
        return out

    def test_every_licence_outcome_in_every_mode(self):
        for mode, kw in self.modes():
            per_tier = {}
            for label, row, state in self.ROWS:
                with self.subTest(mode=mode, licence=label):
                    p = self.run_pipe(store={}, **dict(kw, **row))
                    self.assertEqual(p.licence_json["state"], state)
                    got = self.collect(p)
                    self.assertTrue(got)
                    per_tier.setdefault(LS.mode(p.licence_json), []).append(got)
                    for b in got.values():
                        for w in LICENCE_WORDS:
                            self.assertNotIn(w, b)
            # within a tier the same files hold the same bytes; across tiers the head / working-tree verdicts agree
            for tier, lst in per_tier.items():
                for g in lst[1:]:
                    self.assertEqual(g, lst[0], (mode, tier))
            free, paid = per_tier["free"][0], per_tier["paid"][0]
            if mode == "scan":     # the same tree, the same targets: the same files
                self.assertEqual(free, paid)
            elif mode == "diff":   # the free fallback scans the head tree: the paid run's head reports
                self.assertEqual(free, {k: v for k, v in paid.items() if not k.startswith("reports/base/")})
            else:                  # the free fallback scans the working tree, the paid run the repositories
                self.assertEqual(set(free.values()) <= set(paid.values()), True)

    def test_blocked_network_during_the_licence_step(self):
        """A configured build with a key and no network at all (every connect refused in-process): fail-open
        PAID_UNVERIFIED (no_answer), and the verdicts are those of the verified run."""
        def refuse(*a, **k):
            raise OSError(101, "Network is unreachable (blocked by the test)")
        for mode, kw in self.modes():
            with self.subTest(mode=mode):
                ok = self.run_pipe(store={}, **dict(kw, name="t8-net-ok", behaviour=("200", F.FAR_EXPIRY)))
                with mock.patch.object(socket.socket, "connect", refuse), \
                        mock.patch.object(socket, "create_connection", refuse), \
                        mock.patch.object(T5.licence.SystemClock, "sleep", lambda self, s: None):
                    blocked = self.run_pipe(store={}, **dict(kw, name="t8-net-blocked",
                                                             behaviour=("200", F.FAR_EXPIRY)))
                self.assertEqual((ok.licence_json["state"], blocked.licence_json["state"]),
                                 ("PAID_VERIFIED", "PAID_UNVERIFIED"))
                self.assertEqual(blocked.licence_json["unverified_cause"], "no_answer")
                self.assertEqual(self.collect(blocked), self.collect(ok))
                for name in (diff.FILE_NAME, org.FILE_NAME, sarif.FILE_NAME, junit.FILE_NAME):
                    pa, pb = os.path.join(ok.out_dir, name), os.path.join(blocked.out_dir, name)
                    self.assertEqual(os.path.exists(pa), os.path.exists(pb))
                    if os.path.exists(pa):
                        self.assertEqual(read(pa), read(pb), name)


# ============================================================================================ network blocked (OS)
def _sandbox_works():
    if sys.platform != "darwin" or not os.access(SANDBOX, os.X_OK):
        return False, "macOS sandbox-exec is not available"
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    code = "import socket; socket.create_connection(('127.0.0.1', %d), timeout=3).close()" % port
    try:
        plain = subprocess.run([PY, "-I", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        boxed = subprocess.run([SANDBOX, "-p", DENY_NETWORK, PY, "-I", "-c", code], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    finally:
        srv.close()
    if plain.returncode != 0:
        return False, "a local connection fails even without the sandbox (the test cannot tell the difference)"
    if boxed.returncode == 0:
        return False, "sandbox-exec did not block the network"
    return True, None


class NetworkBlocked(unittest.TestCase):
    """The steps as real processes (action.yml's commands), with a key: once as they are, once under sandbox-exec
    with every network operation denied. The free outputs are the same bytes. Since T-11 the shipped identifiers are
    set, so the processes run an unconfigured copy of the Action (tests/test_t5_wiring.py action_copy: identifiers
    None, base URL the fake server): the run as it is sends nothing either, and never to Polar."""

    @classmethod
    def setUpClass(cls):
        cls.ok, cls.why = _sandbox_works()
        cls.fake = F.FakePolar()
        cls.copy = T5.action_copy(tempfile.mkdtemp(dir=_TMP["root"]), cls.fake.base, unset=True)

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def setUp(self):
        if not self.ok:
            self.skipTest(self.why)

    def steps(self, root, trees, inputs, wrap):
        if os.path.exists(root):
            shutil.rmtree(root)
        ws, rt = os.path.join(root, "ws"), os.path.join(root, "rt")
        for sub, files in trees.items():
            T2.write_tree(os.path.join(ws, *sub.split("/")) if sub else ws, files)
        os.makedirs(rt)
        work = os.path.join(rt, entry.WORK_PREFIX + "w")
        os.makedirs(work)
        base = {"PATH": os.environ.get("PATH", ""), "RUNNER_TEMP": rt, "GITHUB_WORKSPACE": ws,
                "GITHUB_STEP_SUMMARY": os.path.join(root, "summary.md"), "IC_REPOSITORY": "owner/repo",
                "IC_PR_HEAD_REPO": ""}
        got, codes = {}, []
        for step, extra in (("licence-prep", {"IC_LICENCE_KEY": F.key("t8-sandbox")}),
                            ("licence", {"IC_LICENCE_KEY": F.key("t8-sandbox"), "IC_CACHE_PATH": "",
                                         "IC_CACHE_HIT": ""}),
                            ("scan", dict({"IC_" + k.upper(): v for k, v in inputs.items()},
                                          IC_LICENCE_KEY_GIVEN="true", IC_ANALYZED_AT=AT))):
            env = dict(base, GITHUB_OUTPUT=os.path.join(root, step + ".out"), **extra)
            argv = [PY, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper", step, "--work", work]
            if step == "scan":
                argv += ["--tier", "free"]
            p = subprocess.run(wrap + argv, cwd=self.copy, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            codes.append(p.returncode)
            got["log:" + step] = p.stdout
            got["err:" + step] = p.stderr
            got["out:" + step] = re.sub(rb"ghadelimiter_[0-9a-f]+", b"ghadelimiter_X", read(env["GITHUB_OUTPUT"]))
        got["licence.json"] = read(os.path.join(work, LS.FILENAME))
        got["summary"] = read(base["GITHUB_STEP_SUMMARY"])
        out = os.path.join(rt, entry.OUT_DIR_DEFAULT)
        for dp, dns, fns in os.walk(out):
            for f in fns:
                got[os.path.relpath(os.path.join(dp, f), out)] = read(os.path.join(dp, f))
        return codes, got

    def test_free_outputs_do_not_change_without_network(self):
        T2.need_bench()
        root = os.path.join(_TMP["root"], "netblock")   # the same paths for both runs (report-paths hold them)
        for name, trees, inputs in (
                ("scan", {"": mixed_tree()}, {"targets": MIXED_TARGETS}),
                ("diff", {"base": base_tree(), "head": mixed_tree()},
                 {"mode": "diff", "base_path": "base", "head_path": "head", "targets": MIXED_TARGETS}),
                ("org", {"r/one": mixed_tree(), "": {"compose.yaml": T6.PRIV}},
                 {"mode": "org", "repos": "r/one\n"})):
            with self.subTest(mode=name):
                c1, a = self.steps(root, trees, inputs, [])
                c2, b = self.steps(root, trees, inputs, [SANDBOX, "-p", DENY_NETWORK])
                self.assertEqual(c1, c2)
                self.assertEqual(sorted(a), sorted(b))
                for k in a:
                    self.assertEqual(a[k], b[k], k)
                self.assertEqual(json.loads(a["licence.json"])["state"], "FREE_UNCONFIGURED")
                self.assertEqual(self.fake.requests, [])
                self.assertTrue(any(k.startswith("reports") for k in a))
                self.assertEqual(a["err:scan"], b"")

    def test_detector_without_network_is_the_public_cli(self):
        T2.need_bench()
        if _TMP["public"] is None:
            self.skipTest(_TMP["public_skip"])
        shim = os.path.join(_TMP["root"], "py-nonet")
        with open(shim, "w") as fh:
            fh.write("#!/bin/sh\nexec %s -p '%s' %s \"$@\"\n" % (SANDBOX, DENY_NETWORK, PY))
        os.chmod(shim, 0o755)
        for rel in T2.all_bench_cases()[::4]:
            d, meta = T2.bench_case(rel)
            with self.subTest(case=rel):
                res = launcher.run(VENDOR, d, meta["files"], AT, "High", python=shim)
                self.assertEqual(res["kind"], "verdict", res.get("message"))
                self.assertEqual(res["stdout"], public_cli(d, meta["files"])[1])


# ============================================================================================ I-4: shadowing
BOMB = "import os\nopen(os.path.join(%r, %r), 'w').close()\nraise SystemExit(99)\n"
PLANTED = ["yaml.py", "yaml/__init__.py", "isocheck/__init__.py", "isocheck/cli.py", "isocheck/__main__.py",
           "json.py", "json/__init__.py", "re.py", "argparse.py", "datetime.py", "hashlib.py", "dataclasses.py",
           "typing.py", "enum.py", "copy.py", "functools.py", "collections/__init__.py", "posixpath.py",
           "sitecustomize.py", "usercustomize.py", "socket.py", "time.py"]


def plant(files, marker):
    """The tree plus every planted module (each one, if imported, leaves a file in marker and exits 99) and a
    snapshots/ directory whose docker-sandboxes snapshot would be stale (it would change the verdict)."""
    out = dict(files)
    for m in PLANTED:
        if m.split("/")[0] + ".py" in out or m in out:
            continue
        out[m] = BOMB % (marker, m.replace("/", "_"))
    with open(os.path.join(VENDOR, "snapshots", "docker-sandboxes-2026-11-18.json"), encoding="utf-8") as fh:
        snap = json.load(fh)
    snap["retrieved_at"] = "2020-01-01"
    out["snapshots/docker-sandboxes-2026-11-18.json"] = json.dumps(snap)
    return out


class Shadowing(unittest.TestCase):
    def marker(self):
        m = tempfile.mkdtemp(dir=_TMP["root"])
        return m

    def test_diff_and_org_never_import_from_the_trees(self):
        T2.need_bench()
        m = self.marker()
        clean = {"base": base_tree(), "head": mixed_tree()}
        dirty = {k: plant(v, m) for k, v in clean.items()}
        inputs = dict(mode="diff", base_path="base", head_path="head", targets=MIXED_TARGETS)
        a = run(clean, "paid", **inputs)
        # the runner's environment also points PYTHONPATH / PYTHONSTARTUP at a planted tree (-E must ignore them)
        pdir = os.path.join(_TMP["root"], "pythonpath")
        T2.write_tree(pdir, plant({}, m))
        b = run(dirty, "paid", _env={"PYTHONPATH": pdir, "PYTHONSTARTUP": os.path.join(pdir, "json.py")}, **inputs)
        self.assertEqual(os.listdir(m), [])
        for name in (diff.FILE_NAME,):
            self.assertEqual(a.files()[name], b.files()[name])
        reports = lambda r: {k: v for k, v in r.files().items() if k.startswith("reports/")}   # noqa: E731
        self.assertEqual(reports(a), reports(b))
        # the marked file is bound to the docker-sandboxes snapshot: the tree's snapshots/ would have made it stale
        head_marked = next(t for t in b.rec["targets"] if t["name"] == "marked")["verdict"]
        self.assertEqual([s["stale"] for s in head_marked["snapshots_used"]], [False])
        self.assertEqual((a.code, b.code), (a.code, a.code))
        # org: the planted trees as repositories, and the workspace root planted too
        trees = {"r/one": plant(mixed_tree(), m), "r/two": plant(base_tree(), m), "": plant({}, m)}
        o = run(trees, "paid", mode="org", repos="r/one\nr/two\n", targets=MIXED_TARGETS)
        c = run({"r/one": mixed_tree(), "r/two": base_tree()}, "paid", mode="org", repos="r/one\nr/two\n",
                targets=MIXED_TARGETS)
        self.assertEqual(os.listdir(m), [])
        self.assertEqual(o.files()[org.FILE_NAME], c.files()[org.FILE_NAME])
        self.assertEqual(reports(o), reports(c))

    def test_control_the_planted_modules_would_be_imported(self):
        """Without the launcher, `python -m isocheck` at a planted tree root imports the planted package, and
        without --snapshots the CLI reads the tree's snapshots/ (so the test above can see a break)."""
        m = self.marker()
        tree = os.path.join(_TMP["root"], "control-tree")
        T2.write_tree(tree, plant({"compose.yaml": T6.MARKED}, m))
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": VENDOR}
        p = subprocess.run([PY, "-B", "-m", "isocheck", "compose.yaml", "--json", "--analyzed-at", AT], cwd=tree,
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(p.returncode, 99)
        self.assertNotEqual(os.listdir(m), [])

    def test_isolated_flag_alternative_measured(self):
        """§2.3 (2) names `-I` as an alternative to `-E -s`. Measured here, not adopted: with -I there is no ''
        entry, so LAUNCHER's `sys.path[0] = v` replaces the first standard-library entry (python3X.zip) instead of
        the working directory. The bytes are the same on these interpreters because that zip does not exist; on
        a Python whose standard library is in that zip, -I with this LAUNCHER would lose the stdlib (see the
        report, T-8 §4.3)."""
        T2.need_bench()
        m = self.marker()
        tree = os.path.join(_TMP["root"], "isolated-tree")
        T2.write_tree(tree, plant(mixed_tree(), m))
        probe = subprocess.run([PY, "-I", "-c", "import sys; print(repr(sys.path[0]))"], cwd=tree,
                               stdout=subprocess.PIPE, text=True).stdout.strip()
        es = subprocess.run([PY, "-E", "-s", "-c", "import sys; print(repr(sys.path[0]))"], cwd=tree,
                            stdout=subprocess.PIPE, text=True).stdout.strip()
        self.assertEqual(es, "''")
        self.assertNotEqual(probe, "''")
        self.assertTrue(probe.endswith(".zip'"), probe)
        for name, files in (("stack", ["stack/compose.yaml", "stack/compose.override.yaml"]),
                            ("marked", ["marked/compose.yaml"]), ("fw", ["fw/devcontainer.json"])):
            cmd = launcher.command(PY, VENDOR, files, AT, "High")
            iso = [cmd[0], "-I", "-B"] + cmd[4:]
            a = subprocess.run(cmd, cwd=tree, env=launcher.child_env(os.environ), stdout=subprocess.PIPE)
            b = subprocess.run(iso, cwd=tree, env=launcher.child_env(os.environ), stdout=subprocess.PIPE)
            self.assertEqual(a.stdout, b.stdout, name)
            self.assertTrue(a.stdout.startswith(b"{"))
        self.assertEqual(os.listdir(m), [])


# ============================================================================================ I-4: clock
SHIM = r'''
import os, sys, time, datetime as _dt
LOG = os.environ.get("T8_CLOCK_LOG") or %(log)r
SHIFT = %(shift)r
def _rec(name):
    with open(LOG, "a") as fh:
        fh.write(name + "\n")
_time, _time_ns, _localtime, _gmtime, _ctime, _strftime = (time.time, time.time_ns, time.localtime, time.gmtime,
                                                           time.ctime, time.strftime)
def _t():
    _rec("time.time"); return _time() + SHIFT
def _tns():
    _rec("time.time_ns"); return _time_ns() + int(SHIFT * 1e9)
def _lt(*a):
    if not a or a[0] is None: _rec("time.localtime"); return _localtime(_time() + SHIFT)
    return _localtime(*a)
def _gt(*a):
    if not a or a[0] is None: _rec("time.gmtime"); return _gmtime(_time() + SHIFT)
    return _gmtime(*a)
def _ct(*a):
    if not a or a[0] is None: _rec("time.ctime"); return _ctime(_time() + SHIFT)
    return _ctime(*a)
def _sf(fmt, *a):
    if not a: _rec("time.strftime"); return _strftime(fmt, _localtime(_time() + SHIFT))
    return _strftime(fmt, *a)
time.time, time.time_ns, time.localtime, time.gmtime, time.ctime, time.strftime = _t, _tns, _lt, _gt, _ct, _sf
class _D(_dt.date):
    @classmethod
    def today(cls):
        _rec("date.today"); return cls.fromtimestamp(_time() + SHIFT)
class _DT(_dt.datetime):
    @classmethod
    def now(cls, tz=None):
        _rec("datetime.now"); return cls.fromtimestamp(_time() + SHIFT, tz)
    @classmethod
    def utcnow(cls):
        _rec("datetime.utcnow"); return cls.utcfromtimestamp(_time() + SHIFT)
    @classmethod
    def today(cls):
        _rec("datetime.today"); return cls.fromtimestamp(_time() + SHIFT)
_dt.date, _dt.datetime = _D, _DT
args = sys.argv[1:]
i = 0
while args[i] in ("-E", "-s", "-B", "-I", "-X"):
    i += 2 if args[i] == "-X" else 1   # -X utf8 (T-12 fix): the shim's own interpreter is the one in UTF-8 mode
if args[i] == "-c":
    code, rest = args[i + 1], args[i + 2:]
    sys.argv = ["-c"] + rest
    sys.path[0] = ""            # as `python -c`: the working directory first (LAUNCHER replaces it)
    exec(compile(code, "<string>", "exec"), {"__name__": "__main__"})
elif args[i] == "-m":
    import runpy
    sys.argv = [args[i + 1]] + args[i + 2:]
    sys.path[0] = os.getcwd()   # as `python -m`
    runpy.run_module(args[i + 1], run_name="__main__", alter_sys=True)
else:
    raise SystemExit("shim: unexpected arguments %%r" %% (args,))
'''


def clock_shim(root, shift_days):
    """An executable that runs <python> -E -s -B <shim> <args> with the wall clock moved by shift_days and every
    clock read logged. Returns (path, log path)."""
    os.makedirs(root, exist_ok=True)
    log = os.path.join(root, "clock-reads.log")
    py = os.path.join(root, "shim.py")
    with open(py, "w", encoding="utf-8") as fh:
        fh.write(SHIM % {"log": log, "shift": float(shift_days * 86400)})
    exe = os.path.join(root, "python-shifted")
    with open(exe, "w") as fh:
        fh.write("#!/bin/sh\nexec %s -E -s -B -X utf8 %s \"$@\"\n" % (PY, py))
    os.chmod(exe, os.stat(exe).st_mode | stat.S_IXUSR)
    return exe, log


def log_lines(log):
    if not os.path.exists(log):
        return []
    with open(log) as fh:
        return [l for l in fh.read().splitlines() if l]


def shifted_datetime(day):
    """A datetime class whose now() is noon UTC of `day` (for the wrapper module's own clock reads)."""
    import datetime as _dt
    y, m, d = (int(x) for x in day.split("-"))

    class Shifted(_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            t = _dt.datetime(y, m, d, 12, 0, 0, tzinfo=_dt.timezone.utc)
            return t.astimezone(tz) if tz else t.replace(tzinfo=None)
    return Shifted


class Clock(NeedsPublicCli):
    def test_detector_reads_no_clock_and_a_moved_clock_changes_nothing(self):
        T2.need_bench()
        for shift in (3653, -4000):
            exe, log = clock_shim(os.path.join(_TMP["root"], "clock%d" % shift), shift)
            for rel in T2.all_bench_cases()[::2]:
                d, meta = T2.bench_case(rel)
                with self.subTest(case=rel, shift=shift):
                    res = launcher.run(VENDOR, d, meta["files"], AT, "High", python=exe)
                    self.assertEqual(res["kind"], "verdict", res.get("message"))
                    self.assertEqual(res["stdout"], public_cli(d, meta["files"])[1])
            self.assertEqual(log_lines(log), [])

    def test_control_the_shim_sees_a_clock_read(self):
        """Without --analyzed-at the CLI reads date.today() (the one read the wrapper's argument avoids): the shim
        logs it and the shifted date is in the JSON."""
        T2.need_bench()
        exe, log = clock_shim(os.path.join(_TMP["root"], "clock-control"), 3653)
        d, meta = T2.bench_case("compose/c-s3-claim")
        code = "import sys; v = sys.argv.pop(1); sys.path[0] = v; from isocheck.cli import main; sys.exit(main(" \
               "sys.argv[1:]))"
        p = subprocess.run([exe, "-c", code, VENDOR] + meta["files"] + ["--json", "--snapshots",
                                                                        os.path.join(VENDOR, "snapshots")],
                           cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertIn(p.returncode, (0, 1, 3), p.stderr)
        self.assertEqual(log_lines(log), ["date.today"])
        self.assertNotEqual(json.loads(p.stdout)["analyzed_at"][:4], AT[:4])

    def test_time_zones(self):
        T2.need_bench()
        for rel in T2.all_bench_cases()[::3]:
            d, meta = T2.bench_case(rel)
            ref = public_cli(d, meta["files"])[1]
            for tz in ("Pacific/Kiritimati", "Etc/GMT+12", "UTC"):
                with self.subTest(case=rel, tz=tz):
                    res = launcher.run(VENDOR, d, meta["files"], AT, "High", environ=dict(os.environ, TZ=tz))
                    self.assertEqual(res["stdout"], ref)

    def test_wrapper_outputs_with_a_moved_clock(self):
        """In-process: the scan step's clock (its only read: the default of analyzed-at) moved; analyzed-at given.
        Every file, the summary, the outputs and the annotations are the same in every mode."""
        T2.need_bench()
        for name, trees, inputs in (
                ("scan", {"": mixed_tree()}, dict(targets=MIXED_TARGETS)),
                ("diff", {"base": base_tree(), "head": mixed_tree()},
                 dict(mode="diff", base_path="base", head_path="head", targets=MIXED_TARGETS)),
                ("org", {"r/one": mixed_tree(), "r/two": base_tree(), "": mixed_tree()},
                 dict(mode="org", repos="r/one\nr/two\n", targets=MIXED_TARGETS))):
            for tier in ("paid", "free"):
                with self.subTest(mode=name, tier=tier):
                    lic = PAID_DOCS["PAID_VERIFIED"] if tier == "paid" else FREE_DOCS["FREE_UNCONFIGURED"]
                    root = os.path.join(_TMP["root"], "wclock-%s-%s" % (name, tier))
                    got = []
                    for day in (AT, LATER, "1999-01-01"):
                        if os.path.exists(root):
                            shutil.rmtree(root)
                        # the clock given to scan() and the wrapper's own datetime both moved to `day`
                        with mock.patch.object(entry, "datetime", shifted_datetime(day)):
                            r = Run(trees, dict(inputs, analyzed_at=AT), tier=tier, lic=lic,
                                    clock=lambda d=day: d, root=root).run()
                        got.append((r.code, r.files(), r.summary, r.outputs, r.annotations()))
                    self.assertEqual(got[1], got[0])
                    self.assertEqual(got[2], got[0])
                    # control: without analyzed-at the clock is used, and it shows
                    shutil.rmtree(root)
                    r = Run(trees, inputs, tier=tier, lic=lic, clock=lambda: LATER, root=root).run()
                    self.assertEqual(r.outputs["analyzed-at"], LATER)
                    self.assertNotEqual(r.files(), got[0][1])

    def test_scan_step_process_reads_the_clock_only_for_the_default(self):
        """The scan step as a process under the shim: with analyzed-at given, no clock read in the wrapper's process;
        without it, exactly one (datetime.now: the UTC date of §4.3)."""
        T2.need_bench()
        exe, log = clock_shim(os.path.join(_TMP["root"], "clock-wrapper"), 3653)
        for given, want in ((True, []), (False, ["datetime.now"])):
            with self.subTest(analyzed_at_given=given):
                if os.path.exists(log):
                    os.remove(log)
                root = os.path.join(_TMP["root"], "clock-wrapper-run")
                if os.path.exists(root):
                    shutil.rmtree(root)
                ws, rt = os.path.join(root, "ws"), os.path.join(root, "rt")
                T2.write_tree(ws, mixed_tree())
                work = os.path.join(rt, entry.WORK_PREFIX + "w")
                os.makedirs(work)
                with open(os.path.join(work, LS.FILENAME), "w", encoding="utf-8") as fh:
                    json.dump(PAID_DOCS["PAID_VERIFIED"], fh)
                env = {"PATH": os.environ.get("PATH", ""), "RUNNER_TEMP": rt, "GITHUB_WORKSPACE": ws,
                       "GITHUB_OUTPUT": os.path.join(root, "out.txt"),
                       "GITHUB_STEP_SUMMARY": os.path.join(root, "summary.md"), "IC_TARGETS": MIXED_TARGETS,
                       "T8_CLOCK_LOG": log}
                if given:
                    env["IC_ANALYZED_AT"] = AT
                p = subprocess.run([exe, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper", "scan", "--work", work,
                                    "--tier", "paid"],
                                   cwd=ACTION, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(p.returncode, 2, p.stderr)   # the mixed tree's input errors
                self.assertEqual(log_lines(log), want)
                at = T2.parse_outputs(env["GITHUB_OUTPUT"])["analyzed-at"]
                self.assertEqual(at == AT, given)
                self.assertTrue(os.path.exists(os.path.join(rt, entry.OUT_DIR_DEFAULT, sarif.FILE_NAME)))


# ============================================================================================ I-2
def json_keys(doc, out=None):
    out = set() if out is None else out
    if isinstance(doc, dict):
        for k, v in doc.items():
            out.add(k)
            json_keys(v, out)
    elif isinstance(doc, list):
        for v in doc:
            json_keys(v, out)
    return out


class NoLicenceInLicensedOutputs(unittest.TestCase):
    def test_verdicts_diff_and_aggregate_hold_no_licence_information(self):
        T2.need_bench()
        docs = {}
        for st, lic in sorted(PAID_DOCS.items()):
            with self.subTest(state=st):
                d = run({"base": base_tree(), "head": mixed_tree()}, "paid", lic=lic, mode="diff", base_path="base",
                        head_path="head", targets=MIXED_TARGETS, licence_key_given="true")
                o = run({"r/one": mixed_tree(), "r/two": base_tree()}, "paid", lic=lic, mode="org",
                        repos="r/one\nr/two\n", targets=MIXED_TARGETS)
                for r, name in ((d, diff.FILE_NAME), (o, org.FILE_NAME)):
                    files = r.files()
                    docs.setdefault(name, set()).add(files[name])
                    for rel, b in files.items():
                        if rel == name or rel.startswith("reports/"):
                            for w in LICENCE_WORDS:
                                self.assertNotIn(w, b, (rel, w))
                            keys = json_keys(json.loads(b))
                            self.assertEqual([k for k in keys if re.search(r"licen|polar|benefit|organi[sz]ation|"
                                                                           r"tier|expir|key_hash|unverified", k,
                                                                           re.I)], [], rel)
                # the licence state is in licence.json only: the band of the summary, never the documents
                self.assertIn("Paid tier", d.summary)
        self.assertEqual({k: len(v) for k, v in docs.items()}, {diff.FILE_NAME: 1, org.FILE_NAME: 1})

    def test_document_schemas_have_no_licence_field(self):
        T2.need_bench()
        d = run({"base": base_tree(), "head": mixed_tree()}, "paid", mode="diff", base_path="base",
                head_path="head", targets=MIXED_TARGETS)
        o = run({"r/one": mixed_tree()}, "paid", mode="org", repos="r/one\n", targets=MIXED_TARGETS)
        self.assertEqual(sorted(d.rec["diff"]), ["analyzed_at", "schema", "summary", "targets"])
        self.assertNotIn("licence", json.dumps(sorted(o.rec["org"])))
        for r in (d, o):
            for rel, b in r.files().items():
                if rel.startswith("reports/"):
                    self.assertEqual(sorted(json.loads(b)), sorted(json.loads(read(
                        next(x[2]["report_path"] for x in d.sides() if x[2]["report_path"])))))


# ============================================================================================ I-3
def band_free(summary):
    """The summary without the parts that are about the licence (the header's tier word, the band, the licence
    notes): what must be the same whatever the state."""
    lines = summary.split("\n")
    out = []
    for i, l in enumerate(lines):
        if i == 0:
            l = re.sub(r"\((free|paid) tier\)", "(? tier)", l)
        elif l.startswith("> "):
            continue
        out.append(l)
    text = "\n".join(out)
    return text.split("\nLicence step notes")[0]


class Derived(unittest.TestCase):
    def rebuild_targets(self, r, side_targets):
        """The targets as the renderers take them, from the verdict files on disk (not from the run's memory)."""
        out = []
        for t in side_targets:
            b = read(t["report_path"]) if t["report_path"] else None
            out.append({"n": t["n"], "name": t["name"], "files": list(t["files"]), "kind": t["kind"],
                        "result": dict(t["result"]), "report_path": t["report_path"], "report": b,
                        "verdict": json.loads(b) if b else None})
        return out

    def test_scan_outputs_rebuilt_from_the_verdict_files(self):
        T2.need_bench()
        r = run({"": mixed_tree()}, "paid", targets=MIXED_TARGETS, fail_severity="Medium")
        files = r.files()
        ts = self.rebuild_targets(r, r.rec["targets"])
        self.assertEqual(sarif.render(ts, r.rec["tree"], r.rec["tree_rel"] or ""), files[sarif.FILE_NAME])
        self.assertEqual(junit.render(ts, r.rec["tree"], r.rec["tree_rel"] or ""), files[junit.FILE_NAME])
        # the summary and the annotations: a fresh run record (inputs only) + the rebuilt targets
        opts, problems = entry.read_inputs(r.env, lambda: "1999-01-01")
        self.assertEqual(problems, [])
        rec = entry.new_run(opts, "paid", PAID_DOCS["PAID_VERIFIED"])
        rec.update(tree=r.rec["tree"], tree_rel=r.rec["tree_rel"], targets=ts, skipped=r.rec["skipped"],
                   out_dir=r.out, paid_outputs={k: r.outputs[k] for k in ("sarif-path", "junit-path")})
        o = {k: rec[k] or entry.DEFAULTS[k] for k in ("indeterminate", "on_input_error", "on_error")}
        rec["exit"] = exitcode.action_code(ts, o, rec["report_only"], False, [])
        rec["detector_exit"] = exitcode.detector_code(ts, False)
        self.assertEqual((rec["exit"], rec["detector_exit"]), (r.code, int(r.outputs["exit-code"])))
        self.assertEqual(render.summary(rec), r.summary)
        anns = [a for a in r.annotations() if "title=IsoCheck licence" not in a]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            render.emit_annotations(rec)
        self.assertEqual(buf.getvalue().splitlines(), [a for a in anns if not a.startswith(("::error title=IsoCheck::",
                                                                                            "::warning title=IsoCheck::"))])

    def test_diff_and_org_rebuilt_from_the_verdict_files(self):
        T2.need_bench()
        d = run({"base": base_tree(), "head": mixed_tree()}, "paid", mode="diff", base_path="base",
                head_path="head", targets=MIXED_TARGETS, fail_on="any-change")
        base = {t["name"]: t for t in self.rebuild_targets(d, d.rec["base"]["targets"])}
        head = {t["name"]: t for t in self.rebuild_targets(d, d.rec["targets"])}
        pairs = [(n, base.get(n), head.get(n)) for n in sorted(set(base) | set(head))]
        data = diff.render(pairs, AT)
        self.assertEqual(data, d.files()[diff.FILE_NAME])
        doc = json.loads(data)
        g = diff.gate(doc, "any-change", "High", False, "warn", False)
        self.assertEqual(g["result"], d.outputs["gate"])
        bl = {n: {"verdict": t["verdict"]} for n, t in base.items()}
        self.assertEqual(sarif.render(list(head.values()), d.rec["tree"], d.rec["tree_rel"] or "", baseline=bl),
                         d.files()[sarif.FILE_NAME])
        o = run({"r/one": mixed_tree(), "r/two": base_tree()}, "paid", mode="org", repos="r/two\nr/one\n",
                targets=MIXED_TARGETS, fail_on="finding")
        reps = []
        for rep in o.rec["org_repos"]:
            reps.append({"name": rep["name"], "targets": self.rebuild_targets(o, rep["targets"]),
                         "skipped_targets": rep["skipped_targets"]})
        data = org.render(AT, 100, reps, o.rec["org_skipped"])
        self.assertEqual(data, o.files()[org.FILE_NAME])
        g = org.gate(json.loads(data), "finding", {"indeterminate": "warn", "on_input_error": "fail",
                                                   "on_error": "warn"})
        self.assertEqual((g["result"], g["code"]), (o.outputs["gate"], o.code))

    def test_gate_settings_change_the_gate_only(self):
        T2.need_bench()
        t = {"": mixed_tree()}
        a = run(t, "paid", targets=MIXED_TARGETS)
        b = run(t, "paid", targets=MIXED_TARGETS, indeterminate="fail", on_input_error="warn", on_error="fail")
        for name in (sarif.FILE_NAME, junit.FILE_NAME):
            self.assertEqual(a.files()[name], b.files()[name], name)
        self.assertNotEqual(a.code, b.code)
        trees = {"base": base_tree(), "head": mixed_tree()}
        per = {}
        for fo in diff.FAIL_ON:
            for cw in ("false", "true"):
                r = run(trees, "paid", mode="diff", base_path="base", head_path="head", targets=MIXED_TARGETS,
                        fail_on=fo, fail_on_claim_withdrawn=cw, fail_on_claim_added=cw, indeterminate="fail")
                per[(fo, cw)] = r
        docs = {k: (r.files()[diff.FILE_NAME], r.files()[sarif.FILE_NAME], r.files()[junit.FILE_NAME])
                for k, r in per.items()}
        self.assertEqual(len(set(docs.values())), 1)
        self.assertGreater(len({(r.code, r.outputs["gate"]) for r in per.values()}), 1)
        trees = {"r/one": mixed_tree(), "r/two": base_tree()}
        o1 = run(trees, "paid", mode="org", repos="r/one\nr/two\n", fail_on="none", targets=MIXED_TARGETS)
        o2 = run(trees, "paid", mode="org", repos="r/one\nr/two\n", fail_on="finding", indeterminate="fail",
                 targets=MIXED_TARGETS)
        self.assertEqual(o1.files()[org.FILE_NAME], o2.files()[org.FILE_NAME])
        self.assertEqual((o1.code, o2.code != 0), (0, True))

    def test_same_kind_of_output_is_the_same_in_every_state(self):
        """Paid states: SARIF, JUnit, diff, aggregate and the summary's verdict part are the same bytes. Free and
        paid: the summary differs only in the licence parts, and the annotations only in the licence ones."""
        T2.need_bench()
        t = {"": mixed_tree()}
        runs = {st: run(t, LS.mode(doc), lic=doc, targets=MIXED_TARGETS) for st, doc in sorted(ALL_DOCS.items())}
        paid = [r for st, r in runs.items() if st in PAID_DOCS]
        for name in (sarif.FILE_NAME, junit.FILE_NAME):
            self.assertEqual(len({r.files()[name] for r in paid}), 1, name)
        bodies = {st: band_free(r.summary) for st, r in runs.items()}
        self.assertEqual(len(set(bodies.values())), 1, sorted(bodies))
        anns = {st: [a for a in r.annotations() if "title=IsoCheck licence" not in a] for st, r in runs.items()}
        self.assertEqual(len({tuple(v) for v in anns.values()}), 1)
        for name, inputs in (("diff", dict(mode="diff", base_path="base", head_path="head", targets=MIXED_TARGETS)),
                             ("org", dict(mode="org", repos="r/one\nr/two\n", targets=MIXED_TARGETS))):
            trees = ({"base": base_tree(), "head": mixed_tree()} if name == "diff"
                     else {"r/one": mixed_tree(), "r/two": base_tree()})
            rs = [run(trees, "paid", lic=doc, **inputs) for doc in PAID_DOCS.values()]
            fname = diff.FILE_NAME if name == "diff" else org.FILE_NAME
            self.assertEqual(len({r.files()[fname] for r in rs}), 1, name)
            self.assertEqual(len({band_free(r.summary) for r in rs}), 1, name)


# ============================================================================================ U-5 (on PATH)
OTHER_VERSIONS = ("3.10", "3.11", "3.12", "3.13")


def other_pythons():
    out = {}
    for v in OTHER_VERSIONS:
        p = shutil.which("python" + v)
        if p:
            got = subprocess.run([p, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"],
                                 stdout=subprocess.PIPE, text=True).stdout.strip()
            if got == v:
                out[v] = p
    return out


class CrossVersion(unittest.TestCase):
    """U-5 on the development bench, for the Python versions found on PATH (at least two are needed)."""

    @classmethod
    def setUpClass(cls):
        cls.pys = other_pythons()

    def setUp(self):
        if len(self.pys) < 2:
            self.skipTest("fewer than two of Python %s on PATH (found: %s)" % (", ".join(OTHER_VERSIONS),
                                                                                ", ".join(self.pys) or "none"))

    def test_detector_bytes_on_the_bench(self):
        T2.need_bench()
        for rel in T2.all_bench_cases():
            d, meta = T2.bench_case(rel)
            outs = {}
            for v, p in sorted(self.pys.items()):
                res = launcher.run(VENDOR, d, meta["files"], "2027-03-19", "High", python=p)
                outs[v] = (res["kind"], res["code"], res["stdout"])
            with self.subTest(case=rel):
                self.assertEqual(len(set(outs.values())), 1, sorted(outs))

    def test_wrapper_documents(self):
        """The scan step as a process under each version (same absolute paths): every file in out-dir, the summary
        and the outputs, for the paid diff and org."""
        T2.need_bench()
        root = os.path.join(_TMP["root"], "xv")
        got = {}
        for v, p in sorted(self.pys.items()):
            for name, trees, inputs in (
                    ("diff", {"base": base_tree(), "head": mixed_tree()},
                     {"IC_MODE": "diff", "IC_BASE_PATH": "base", "IC_HEAD_PATH": "head", "IC_TARGETS": MIXED_TARGETS}),
                    ("org", {"r/one": mixed_tree(), "r/two": base_tree()},
                     {"IC_MODE": "org", "IC_REPOS": "r/one\nr/two\n", "IC_TARGETS": MIXED_TARGETS})):
                if os.path.exists(root):
                    shutil.rmtree(root)
                ws, rt = os.path.join(root, "ws"), os.path.join(root, "rt")
                for sub, files in trees.items():
                    T2.write_tree(os.path.join(ws, sub), files)
                work = os.path.join(rt, entry.WORK_PREFIX + "w")
                os.makedirs(work)
                with open(os.path.join(work, LS.FILENAME), "w", encoding="utf-8") as fh:
                    json.dump(PAID_DOCS["PAID_VERIFIED"], fh)
                env = dict(inputs, PATH=os.environ.get("PATH", ""), RUNNER_TEMP=rt, GITHUB_WORKSPACE=ws,
                           GITHUB_OUTPUT=os.path.join(root, "out.txt"),
                           GITHUB_STEP_SUMMARY=os.path.join(root, "summary.md"), IC_ANALYZED_AT=AT)
                pr = subprocess.run([p, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper", "scan", "--work", work,
                                     "--tier", "paid"],
                                    cwd=ACTION, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                files = {"exit": str(pr.returncode).encode(), "summary": read(env["GITHUB_STEP_SUMMARY"]),
                         "outputs": re.sub(rb"ghadelimiter_[0-9a-f]+", b"X", read(env["GITHUB_OUTPUT"]))}
                out = os.path.join(rt, entry.OUT_DIR_DEFAULT)
                for dp, dns, fns in os.walk(out):
                    for f in fns:
                        files[os.path.relpath(os.path.join(dp, f), out)] = read(os.path.join(dp, f))
                got.setdefault(name, {})[v] = files
        for name, per in got.items():
            vs = sorted(per)
            for v in vs[1:]:
                with self.subTest(mode=name, versions=(vs[0], v)):
                    self.assertEqual(per[v], per[vs[0]])


if __name__ == "__main__":
    unittest.main()
