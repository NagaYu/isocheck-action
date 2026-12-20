"""Action fix tests (ACTION-AUDIT.md §7, 2026-12-20): the defects of the Action-layer audit, each reproduced as the
audit did (reports/action-audit/repro_scan.py, repro_licence.py) and checked fixed.

    python3.12 -B -m unittest discover -s action/tests -p test_action_fix.py -v      (from the development repository)

A-1  a detector that ran and stopped without a verdict fails the step (input error), in scan and in the paid diff
A-2  no line of the detector's stderr can be read by the runner as a workflow command (`::`, legacy `##[`)
A-3  an out-dir in the workspace is never written through a planted symlink
A-4  the detector reads nothing outside the input tree (symlink, `../..` reference, absolute reference)
A-5  path / head-path / base-path must be in the workspace; out-dir in the workspace or RUNNER_TEMP
A-6  the summary makes no link, mention or emoji out of the customer's text; no control or bidi character is shown
L-1  a licence key that does not have a licence key's shape is FREE_INVALID with nothing sent and no cache
L-2  a definitive answer stays when the cache record cannot be written

Scan-step cases run `python -m wrapper scan` as a process from action/, as action.yml does, with W/licence.json
written directly (free: FREE_NO_KEY, paid: PAID_VERIFIED), as the audit's reproduction did. Licence cases use the fake
Polar server on 127.0.0.1 (tests/polar_fake.py) with its test identifiers patched in memory; nothing is sent to Polar.
"""
import contextlib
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
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
sys.dont_write_bytecode = True
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)

import polar_fake as F  # noqa: E402
from test_t2_scan import reference_cli  # noqa: E402   (python -B: no .pyc in vendor/)
from wrapper import __main__ as entry  # noqa: E402
from wrapper import gh, launcher, licence, licence_config  # noqa: E402

PY = sys.executable
AT = "2026-12-20"
DEV = ".devcontainer/devcontainer.json"
PRIV = '{"image": "x", "privileged": true}'
LONE_SURROGATE = '{"image": "x", "privileged": true, "containerEnv": {"A\\ud800": "1"}}'
DEEP = '{"image": "x", "privileged": true, "x": ' + "[" * 100000 + "]" * 100000 + "}"
SECRET = "token: FAKE-SECRET-ONE\n  bad: FAKE-SECRET-LINE-2 [\n"
_TMP = {"root": None}


def setUpModule():
    _TMP["root"] = tempfile.mkdtemp(prefix="ic-fix-")
    F.RELEASE[0] = threading.Event()


def tearDownModule():
    shutil.rmtree(_TMP["root"], ignore_errors=True)


def write(root, spec):
    for rel, content in spec.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        if isinstance(content, tuple):          # ("symlink", target)
            os.symlink(content[1], p)
        else:
            with open(p, "w", encoding="utf-8", newline="") as fh:
                fh.write(content)


def read(p, mode="r"):
    with open(p, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


class Case(object):
    """A workspace and a RUNNER_TEMP side by side under `base`; `outside` files go in `base` itself."""

    def __init__(self, files, outside=None):
        self.base = tempfile.mkdtemp(dir=_TMP["root"])
        self.ws, self.rt = os.path.join(self.base, "workspace"), os.path.join(self.base, "runner_temp")
        os.makedirs(self.ws)
        os.makedirs(self.rt)
        write(self.ws, files)
        write(self.base, outside or {})

    def scan(self, tier="free", **inputs):
        work = tempfile.mkdtemp(prefix=entry.WORK_PREFIX, dir=self.rt)
        state = "PAID_VERIFIED" if tier == "paid" else "FREE_NO_KEY"
        with open(os.path.join(work, "licence.json"), "w") as fh:
            json.dump({"schema": "isocheck.licence-state/v1", "state": state, "expires_at": None,
                       "key_hash_prefix": "0123abcd" if tier == "paid" else None, "expiry_notice_days": None,
                       "unverified_cause": None}, fh)
        out, summ = os.path.join(self.base, "github_output"), os.path.join(self.base, "step_summary")
        for f in (out, summ):
            open(f, "w").close()
        env = {"PATH": os.environ.get("PATH", ""), "GITHUB_WORKSPACE": self.ws, "RUNNER_TEMP": self.rt,
               "GITHUB_OUTPUT": out, "GITHUB_STEP_SUMMARY": summ, "IC_REPOSITORY": "owner/repo",
               "IC_PR_HEAD_REPO": "", "IC_ANALYZED_AT": AT}
        for k, v in inputs.items():
            env["IC_" + k.upper()] = v
        p = subprocess.run([PY, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper", "scan", "--work", work, "--tier",
                            tier], cwd=ACTION, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        outs = {}
        for line in read(out).splitlines():
            if "=" in line and "<<" not in line:
                k, v = line.split("=", 1)
                outs[k] = v
        self.code, self.outputs, self.summary = p.returncode, outs, read(summ)
        self.stdout = p.stdout.decode("utf-8")
        self.stderr = p.stderr.decode("utf-8", "replace")
        shutil.rmtree(work, ignore_errors=True)
        return self


class Base(unittest.TestCase):
    def case(self, files, outside=None):
        return Case(files, outside)


# ================================================================================================ A-1
class A1CrashFailsClosed(Base):
    def test_scan(self):
        for name, body in (("control", PRIV), ("lone surrogate", LONE_SURROGATE), ("deep nesting", DEEP)):
            with self.subTest(name):
                c = self.case({DEV: body}).scan()
                if name == "control":
                    self.assertEqual((c.code, c.outputs["exit-code"], c.outputs["finding-count"]), (1, "1", "1"))
                    continue
                self.assertEqual((c.code, c.outputs["exit-code"]), (2, "2"), c.stdout)
                self.assertIn("input error: the detector stopped on this target's files without a verdict",
                              c.stdout)
                self.assertNotIn("internal error", c.stdout)

    def test_on_input_error_warn_still_relaxes_it(self):
        c = self.case({DEV: LONE_SURROGATE}).scan(on_input_error="warn")
        self.assertEqual(c.code, 0)
        self.assertIn("::warning", c.stdout)

    def test_paid_diff_head_crash(self):
        c = self.case({"base/" + DEV: '{"image": "x"}', "head/" + DEV: LONE_SURROGATE})
        c.scan(tier="paid", mode="diff", base_path="base", head_path="head")
        self.assertEqual(c.code, 2, c.stdout)
        # the gate itself is evaluated over the targets that have a verdict (recorded in ACTION-AUDIT.md §7.3)
        self.assertEqual(c.outputs["gate"], "pass")

    def test_paid_diff_base_crash_is_a_warning(self):
        c = self.case({"base/" + DEV: LONE_SURROGATE, "head/" + DEV: '{"image": "x"}'})
        c.scan(tier="paid", mode="diff", base_path="base", head_path="head")
        self.assertEqual(c.code, 0, c.stdout)
        self.assertIn("base target 1", c.stdout)

    def test_paid_org_fail_on_finding(self):
        c = self.case({"r1/" + DEV: LONE_SURROGATE, "r2/" + DEV: '{"image": "x"}'})
        c.scan(tier="paid", mode="org", repos="r1\nr2\n", fail_on="finding")
        self.assertEqual(c.code, 2, c.stdout)

    def test_launcher_kinds(self):
        d = tempfile.mkdtemp(dir=_TMP["root"])
        write(d, {DEV: LONE_SURROGATE})
        res = launcher.run(entry.VENDOR, d, [DEV], AT, "High")
        self.assertEqual((res["kind"], res["crash"]), ("input-error", True))
        write(d, {"bad.yaml": "a: [\n"})
        res = launcher.run(entry.VENDOR, d, ["bad.yaml"], AT, "High")
        self.assertEqual((res["kind"], res["code"], res["crash"]), ("input-error", 2, False))


# ================================================================================================ A-2
class A2NoWorkflowCommandsFromStderr(Base):
    ALLOWED = ("group", "endgroup", "error", "warning", "notice")

    def check_log(self, stdout):
        """The runner's rule (ActionCommandManager): a line that starts with `::` after leading spaces is a V2
        command (ours, escaped by gh.command; the legacy form is then not tried); any other line is a legacy command
        if it contains `##[` anywhere."""
        for line in stdout.splitlines():
            if not line.lstrip().startswith("::"):
                self.assertNotIn("##[", line)
            if line.lstrip().startswith("::"):
                self.assertTrue(line.startswith("::"), line)
                cmd = re.match(r"^::([a-z-]+)", line)
                self.assertIsNotNone(cmd, line)
                self.assertIn(cmd.group(1), self.ALLOWED, line)

    def test_file_content(self):
        c = self.case({".devcontainer/a/devcontainer.json": PRIV,
                       "compose.yaml": "services:\n  app:\n    image: x\n  a##[stop-commands]zzTOKENzz: b: c\n"})
        c.scan()
        self.assertEqual(c.code, 2)
        self.check_log(c.stdout)
        self.assertIn("a# #[stop-commands]zzTOKENzz", c.stdout)      # still readable in the log
        self.assertIn("::error title=IsoCheck S5 FINDING", c.stdout)

    def test_directory_name(self):
        c = self.case({".devcontainer/x ##[warning]SPOOFED/devcontainer.json": "{"}).scan()
        self.check_log(c.stdout)
        self.assertIn("isocheck: cannot parse .devcontainer/x # #[warning]SPOOFED/devcontainer.json", c.stdout)

    def test_colons_and_controls(self):
        c = self.case({"compose.yaml": "services:\n  app:\n    image: x\n  ::warning::x\x1b[31m: b: c\n"}).scan()
        self.check_log(c.stdout)
        self.assertNotIn("\x1b", c.stdout)

    def test_log_line(self):
        self.assertEqual(gh.log_line("::error::x"), ": :error: :x")
        self.assertEqual(gh.log_line("a ##[warning]b ###[c"), "a # #[warning]b ## #[c")
        for s in ("::", ":::", "::::", "##[", "###[", "##[##[", "a\nb::c\r##[d", "\u202e\x1b\x07"):
            out = gh.log_line(s)
            self.assertNotIn("::", out, s)
            self.assertNotIn("##[", out, s)
            self.assertNotIn("\n", out, s)
            self.assertNotIn("\x1b", out, s)
            self.assertNotIn("\u202e", out, s)


# ================================================================================================ A-3
class A3NoWritesThroughSymlinks(Base):
    def run_case(self, rel, target, tier="free", **inputs):
        c = self.case({DEV: PRIV, rel: ("symlink", target)}, outside={"victim.txt": "ORIGINAL\n",
                                                                       "elsewhere/keep.txt": "x"})
        c.scan(tier=tier, out_dir="out", **inputs)
        self.assertEqual(read(os.path.join(c.base, "victim.txt")), "ORIGINAL\n", rel)
        self.assertEqual(sorted(os.listdir(os.path.join(c.base, "elsewhere"))), ["keep.txt"], rel)
        return c

    def test_planted_symlinks(self):
        for rel, target, tier in (("out/reports/1.json.tmp", "../../../victim.txt", "free"),
                                  ("out/reports/1.json", "../../../victim.txt", "free"),
                                  ("out/isocheck.sarif.tmp", "../../victim.txt", "paid"),
                                  ("out/isocheck.sarif", "../../victim.txt", "paid"),
                                  ("out/junit.xml", "../../victim.txt", "paid"),
                                  ("out/reports", "../../elsewhere", "free")):
            with self.subTest(rel):
                c = self.run_case(rel, target, tier)
                self.assertEqual(c.code, 1, c.stdout)
                rd = os.path.join(c.ws, "out", "reports")
                self.assertFalse(os.path.islink(rd))
                self.assertTrue(os.path.isfile(os.path.join(rd, "1.json")))
                self.assertFalse(os.path.islink(os.path.join(rd, "1.json")))

    def test_diff_base_reports_symlink(self):
        c = self.case({"base/" + DEV: '{"image": "x"}', "head/" + DEV: PRIV,
                       "out/reports/base": ("symlink", "../../../elsewhere")},
                      outside={"elsewhere/keep.txt": "x"})
        c.scan(tier="paid", mode="diff", base_path="base", head_path="head", out_dir="out")
        self.assertEqual(sorted(os.listdir(os.path.join(c.base, "elsewhere"))), ["keep.txt"])
        self.assertTrue(os.path.isfile(os.path.join(c.ws, "out", "reports", "base", "1.json")))

    def test_org_reports_symlink(self):
        c = self.case({"r1/" + DEV: PRIV, "out/reports/org": ("symlink", "../../../elsewhere")},
                      outside={"elsewhere/keep.txt": "x"})
        c.scan(tier="paid", mode="org", repos="r1\n", out_dir="out")
        self.assertEqual(sorted(os.listdir(os.path.join(c.base, "elsewhere"))), ["keep.txt"])
        self.assertTrue(os.path.isfile(os.path.join(c.ws, "out", "reports", "org", "1", "1.json")))

    def test_no_temporary_files_left(self):
        c = self.case({DEV: PRIV}).scan(tier="paid", out_dir="out")
        left = [n for _d, _s, fs in os.walk(os.path.join(c.ws, "out")) for n in fs if n.endswith(".tmp")]
        self.assertEqual(left, [])


# ================================================================================================ A-4
class A4ReadsStayInTheTree(Base):
    def assert_refused(self, c):
        self.assertNotIn("FAKE-SECRET", c.stdout + c.stderr + c.summary)
        self.assertEqual(c.code, 2, c.stdout)
        self.assertIn("outside the input tree", c.stdout)

    def test_symlinked_target(self):
        c = self.case({"compose.yaml": ("symlink", "../outside-secret.yml")},
                      outside={"outside-secret.yml": SECRET}).scan()
        self.assert_refused(c)

    def test_relative_reference(self):
        c = self.case({DEV: '{"dockerComposeFile": ["../../outside-secret.yml"], "service": "a"}'},
                      outside={"outside-secret.yml": SECRET}).scan()
        self.assert_refused(c)

    def test_absolute_reference(self):
        c = self.case({}, outside={"outside-secret.yml": SECRET})
        write(c.ws, {DEV: json.dumps({"dockerComposeFile": [os.path.join(c.base, "outside-secret.yml")],
                                      "service": "a"})})
        self.assert_refused(c.scan())

    def test_extends_reference(self):
        c = self.case({"compose.yaml": "services:\n  a:\n    extends:\n      file: ../outside-secret.yml\n"
                                       "      service: b\n"}, outside={"outside-secret.yml": SECRET}).scan()
        self.assert_refused(c)

    def test_outside_the_path_input(self):
        """With `path: sub`, the tree is sub: a reference to the workspace above it is outside the tree."""
        c = self.case({"sub/" + DEV: '{"dockerComposeFile": ["../../compose.yaml"], "service": "a"}',
                       "compose.yaml": "services:\n  a:\n    image: x\n"}).scan(path="sub")
        self.assertEqual(c.code, 2, c.stdout)
        self.assertIn("outside the input tree", c.stdout)

    def test_inside_references_and_symlinks_still_work(self):
        files = {DEV: '{"dockerComposeFile": ["../compose.yaml"], "service": "a"}',
                 "compose.yaml": "services:\n  a:\n    image: x\n    privileged: true\n",
                 "other/compose.yaml": ("symlink", "../compose.yaml")}
        c = self.case(files).scan(targets="dev: %s\nlinked: other/compose.yaml\n" % DEV)
        self.assertEqual(c.code, 1, c.stdout)
        self.assertNotIn("outside the input tree", c.stdout)
        # I-1: the verdict JSON is the public command line's bytes (the hook changes nothing inside the tree)
        code, ref = reference_cli(c.ws, [DEV], at=AT)
        self.assertEqual(code, 1)
        with open(os.path.join(c.rt, entry.OUT_DIR_DEFAULT, "reports", "1.json"), "rb") as fh:
            self.assertEqual(fh.read(), ref)

    def test_hook_is_after_the_import_and_imports_only_sys_before_the_path(self):
        head, tail = launcher.LAUNCHER.split("from isocheck.cli import main; ", 1)
        self.assertEqual(re.findall(r"import (\w+)", head.split("sys.path[0] = v;")[0]), ["sys"])
        self.assertTrue(tail.startswith(launcher.CONFINE))
        self.assertIn("sys.addaudithook(h); sys.exit(main(sys.argv[1:]))", launcher.LAUNCHER)
        self.assertNotIn('"', launcher.LAUNCHER)


# ================================================================================================ A-5
class A5InputsStayInTheWorkspace(Base):
    def test_path(self):
        c = self.case({"x": "y"}, outside={"elsewhere/" + DEV: PRIV,
                                            "ws-link-target/" + DEV: PRIV})
        write(c.ws, {"link": ("symlink", "../ws-link-target")})
        for name, val in (("relative", "../elsewhere"), ("absolute", os.path.join(c.base, "elsewhere")),
                          ("symlink", "link")):
            with self.subTest(name):
                c.scan(path=val)
                self.assertEqual((c.code, c.outputs["finding-count"]), (2, "0"), c.stdout)
                self.assertIn("path: %r is outside the workspace" % val, c.stdout)

    def test_absolute_inside_is_accepted(self):
        c = self.case({"sub/" + DEV: PRIV})
        c.scan(path=os.path.join(c.ws, "sub"))
        self.assertEqual((c.code, c.outputs["finding-count"]), (1, "1"), c.stdout)

    def test_base_and_head(self):
        c = self.case({"head/" + DEV: PRIV}, outside={"base/" + DEV: PRIV})
        c.scan(tier="paid", mode="diff", base_path="../base", head_path="head")
        self.assertEqual(c.code, 2)
        self.assertIn("base-path: '../base' is outside the workspace", c.stdout)
        c.scan(tier="paid", mode="diff", base_path="head", head_path="../base")
        self.assertEqual(c.code, 2)
        self.assertIn("head-path: '../base' is outside the workspace", c.stdout)

    def test_out_dir(self):
        c = self.case({DEV: PRIV})
        c.scan(out_dir="../written-outside")
        self.assertEqual(c.code, 2)
        self.assertFalse(os.path.exists(os.path.join(c.base, "written-outside")))
        self.assertIn("outside the workspace and RUNNER_TEMP", c.stdout)
        c.scan(out_dir=os.path.join(c.rt, "mine"))      # absolute, under RUNNER_TEMP: accepted
        self.assertEqual(c.code, 1, c.stdout)
        self.assertTrue(os.path.isfile(os.path.join(c.rt, "mine", "reports", "1.json")))
        write(c.ws, {"outlink": ("symlink", "../elsewhere-out")})
        os.makedirs(os.path.join(c.base, "elsewhere-out"))
        c.scan(out_dir="outlink")                       # a symlink in the workspace pointing outside it
        self.assertEqual(c.code, 2)
        self.assertEqual(os.listdir(os.path.join(c.base, "elsewhere-out")), [])


# ================================================================================================ A-6
class A6SummaryText(Base):
    EVIL = ("https://evil.example/login @octocat :tada: \x1b[31mRED\x1b[0m \u202eRTL\u202c \x07bell <img src=x> "
            "[click](https://evil.example/a) www.evil.example a@b.example")

    def test_md(self):
        out = gh.md(self.EVIL)
        for probe in ("https://", "@octocat", ":tada:", "\x1b", "\x07", "\u202e", "\u202c", "<img", "[click](",
                      "www.evil", "a@b"):
            self.assertNotIn(probe, out, probe)
        self.assertEqual(out.replace(gh.ZWSP, "").replace("\ufffd", "")[:30], "https://evil.example/login @oc")
        self.assertEqual(gh.md("a: b, x:"), "a: b, x:")       # a colon before a space or the end is left alone
        self.assertEqual(gh.md("C:\\x"), "C:\\\\x")

    def test_command_text(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            gh.warning("a\x1b[31mb\u202ec\x07d\x00e", title="t\u202e\x1b")
        line = buf.getvalue()
        for ch in ("\x1b", "\u202e", "\x07", "\x00"):
            self.assertNotIn(ch, line)
        self.assertEqual(line, "::warning title=t\ufffd\ufffd::a\ufffd[31mb\ufffdc\ufffdd\ufffde\n")

    def test_scan_summary_and_annotations(self):
        dev = ('{\n  // fully isolated sandbox, no network egress ' + self.EVIL + '\n  "image": "x",\n'
               '  "privileged": true\n}\n')
        c = self.case({DEV: dev}).scan(tier="paid")
        for probe in ("https://evil.example/login", "@octocat", ":tada:", "\x1b", "\x07", "\u202e"):
            self.assertNotIn(probe, c.summary, probe)
        for probe in ("\x1b", "\x07", "\u202e"):
            self.assertNotIn(probe, c.stdout, probe)


# ================================================================================================ L-1, L-2
class LicenceRun(object):
    """cmd_licence_prep then cmd_licence as action.yml runs them (the actions/cache steps left out)."""

    def __init__(self, fake, key, restore=None, fork=False):
        self.d = tempfile.mkdtemp(dir=_TMP["root"])
        rt = os.path.join(self.d, "rt")
        self.work = os.path.join(rt, "isocheck.LIC00000")
        os.makedirs(self.work)
        env = {"RUNNER_TEMP": rt, "IC_LICENCE_KEY": key, "IC_REPOSITORY": "o/r",
               "IC_PR_HEAD_REPO": "fork/r" if fork else ""}
        out = os.path.join(self.d, "out")
        n0 = len(fake.requests)
        with mock.patch.multiple(licence_config, BASE_URL=fake.base, ORGANIZATION_ID=F.ORG, BENEFIT_ID=F.BENEFIT), \
                mock.patch.dict(os.environ, {"GITHUB_OUTPUT": out}), contextlib.redirect_stdout(io.StringIO()):
            open(out, "w").close()
            entry.cmd_licence_prep(self.work, env)
            self.prep = self.outs(out)
            env["IC_CACHE_PATH"], env["IC_CACHE_HIT"] = self.prep.get("cache-path", ""), ""
            if restore and env["IC_CACHE_PATH"]:
                restore(env["IC_CACHE_PATH"])
            open(out, "w").close()
            entry.cmd_licence(self.work, env)
            self.lic_out = self.outs(out)
        self.requests = len(fake.requests) - n0
        self.lic = json.loads(read(os.path.join(self.work, "licence.json")))
        ep = os.path.join(self.work, "errors.json")
        self.errors = json.loads(read(ep)) if os.path.exists(ep) else []

    @staticmethod
    def outs(path):
        return dict(l.split("=", 1) for l in read(path).splitlines() if "=" in l)


class L1L2Licence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake = F.FakePolar()

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def test_key_shape(self):
        ok = ("A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D", "ISOCHECK-A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D", "x",
              "a" * 128, F.key("x"))
        bad = ("a" * 129, "has space", "tab\tin", "nul\x00", "esc\x1b", "caf\u00e9", "\u202eRTL", "' OR 1=1 --",
               "<script>", "a.b", "a/b", "a+b")
        for k in ok:
            self.assertTrue(entry.key_shape_ok(k), k)
        for k in bad:
            self.assertFalse(entry.key_shape_ok(k), repr(k))
        self.assertFalse(entry.key_shape_ok(""))

    def test_odd_keys_are_invalid_without_a_request(self):
        for k in ("a" * 129, "has space inside", "caf\u00e9-key", "ctrl\x01key", "' OR 1=1 --", "x" * 5000):
            with self.subTest(repr(k[:20])):
                self.fake.behaviours[k] = ("200", F.FAR_EXPIRY)     # would be paid if it were sent
                r = LicenceRun(self.fake, k)
                self.assertEqual((r.lic["state"], r.lic_out["tier"], r.lic_out["cache-save"], r.requests),
                                 ("FREE_INVALID", "free", "false", 0))
                self.assertEqual(r.prep["cache-key"], "")
                self.assertEqual(r.lic["key_hash_prefix"],
                                 licence.key_hash("polar", F.ORG, licence.normalise_key(k))[:8])
                self.assertEqual(r.errors, [])

    def test_surrounding_whitespace_is_still_stripped_first(self):
        k = F.key("l1-strip")
        self.fake.behaviours[k] = ("200", F.FAR_EXPIRY)
        r = LicenceRun(self.fake, "  %s\n" % k)
        self.assertEqual((r.lic["state"], r.requests), ("PAID_VERIFIED", 1))

    def test_well_shaped_keys_keep_the_designed_outcomes(self):
        """A key of the right shape is sent; a readable refusal other than the documented 404 stays fail-open
        (design §9.1; README "Fail-open" now says so), the documented 404 is FREE_INVALID."""
        for st in (400, 401, 403, 413, 422):
            k = F.key("l1-%d" % st)
            self.fake.behaviours[k] = ("status", st)
            r = LicenceRun(self.fake, k)
            self.assertEqual((r.lic["state"], r.lic["unverified_cause"], r.requests),
                             ("PAID_UNVERIFIED", "action_side", 1), st)
        k = F.key("l1-404")
        self.fake.behaviours[k] = ("404",)
        r = LicenceRun(self.fake, k)
        self.assertEqual((r.lic["state"], r.requests), ("FREE_INVALID", 1))

    def test_fork_and_empty_keys_are_unchanged(self):
        r = LicenceRun(self.fake, "has space inside", fork=True)
        self.assertEqual((r.lic["state"], r.requests), ("FREE_NO_KEY", 0))
        r = LicenceRun(self.fake, " \t\n")
        self.assertEqual((r.lic["state"], r.requests), ("FREE_NO_KEY", 0))

    def test_l2_definitive_404_stays_when_the_record_cannot_be_written(self):
        k = F.key("l2-404")
        self.fake.behaviours[k] = ("404",)
        r = LicenceRun(self.fake, k, restore=lambda d: os.makedirs(os.path.join(d, licence.RECORD_NAME + ".tmp")))
        self.assertEqual((r.lic["state"], r.lic_out["tier"], r.lic_out["cache-save"], r.requests),
                         ("FREE_INVALID", "free", "false", 1))
        self.assertEqual(r.errors, [])

    def test_l2_valid_stays_and_is_not_saved(self):
        k = F.key("l2-200")
        self.fake.behaviours[k] = ("200", F.FAR_EXPIRY)
        r = LicenceRun(self.fake, k, restore=lambda d: os.makedirs(os.path.join(d, licence.RECORD_NAME + ".tmp")))
        self.assertEqual((r.lic["state"], r.lic_out["cache-save"]), ("PAID_VERIFIED", "false"))

    def test_l2_unit(self):
        class Adapter(object):
            provider = "polar"

            def validate(self, req):
                return licence.LV.Result(licence.LV.INVALID, "polar", "http_404")
        d = tempfile.mkdtemp(dir=_TMP["root"])
        with mock.patch.object(licence, "write_record", side_effect=OSError("disk full")):
            doc, save = licence.run("k", d, "", Adapter(), {"organization_id": F.ORG, "benefit_id": F.BENEFIT})
        self.assertEqual((doc["state"], save), ("FREE_INVALID", False))
        with mock.patch.object(licence, "write_record", side_effect=ValueError("not an OSError")):
            self.assertRaises(ValueError, licence.run, "k", d, "", Adapter(),
                              {"organization_id": F.ORG, "benefit_id": F.BENEFIT})


# ================================================================================================ determinism
class Determinism(Base):
    def test_same_bytes_twice(self):
        files = {DEV: PRIV, "compose.yaml": "services:\n  app:\n    image: x\n  a##[x]: b: c\n",
                 ".devcontainer/b/devcontainer.json": LONE_SURROGATE}
        runs = []
        for _ in range(2):
            c = self.case(files).scan(tier="paid")
            outd = os.path.join(c.rt, entry.OUT_DIR_DEFAULT)
            blobs = {n: read(os.path.join(outd, n), "rb") for n in ("isocheck.sarif", "junit.xml")}
            blobs.update({"reports/" + n: read(os.path.join(outd, "reports", n), "rb")
                          for n in sorted(os.listdir(os.path.join(outd, "reports"))) if n.endswith(".json")})
            norm = lambda s: re.sub(r"ghadelimiter_[0-9a-f]+", "D",  # noqa: E731
                                    s.replace(c.base, "BASE").replace(gh.md(c.base), "BASE"))
            runs.append((c.code, norm(c.stdout), norm(c.summary), sorted((k, norm(v)) for k, v in c.outputs.items()),
                         {k: v.replace(c.base.encode("utf-8"), b"BASE") for k, v in blobs.items()}))
        self.assertEqual(runs[0][0], 2)
        self.assertEqual(runs[0][1:4], runs[1][1:4])
        self.assertEqual(runs[0][4], runs[1][4])


if __name__ == "__main__":
    unittest.main()
