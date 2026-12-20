"""T-2 tests (BUSINESS-PHASE1-DESIGN.md §2.3, §4.1, §4.2, §5.2, §9.4; §14 T-2): the launcher, target selection, the
free tier's outputs and the exit code.

  python3 -B -m unittest discover -s action/tests -v

Trees are built in temporary directories (bench inputs are copied, never written). The detector runs as the Action
runs it (wrapper.launcher, -E -s -B -X utf8), so no __pycache__ appears under vendor/ (the T-1 test checks that).
"""
import ast
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
DEV_REPO = os.path.dirname(ACTION)
BENCH = os.path.join(DEV_REPO, "bench")
VENDOR = os.path.join(ACTION, "vendor")
sys.path.insert(0, ACTION)
from wrapper import __main__ as entry  # noqa: E402
from wrapper import exitcode, launcher, licence_state, location, render, selection  # noqa: E402

# T-5: the scan step gets its licence state from the licence step; these T-2 tests give the scan a free state,
# FREE_UNCONFIGURED (identifiers unset, §9.1). tests/test_t5_wiring.py covers the other states.
LICENCE_T5 = licence_state.free_unconfigured()

AT = "2026-12-05"
PY = sys.executable

S3_BASE = ("services:\n  agent:\n    image: alpine\n    # isolated sandbox \u2014 no external egress\n"
           "    network_mode: none\n")
S3_OVERRIDE = "services:\n  agent:\n    network_mode: bridge\n"


HAS_BENCH = os.path.isdir(BENCH)
NO_BENCH = "needs the development repository's bench/ (not part of the Action repository)"


def need_bench():
    """Skip the calling test where the development bench is absent (the Action repository on its own)."""
    if not HAS_BENCH:
        raise unittest.SkipTest(NO_BENCH)


def bench_case(rel):
    need_bench()
    d = os.path.join(BENCH, rel)
    with open(os.path.join(d, "meta.json"), encoding="utf-8") as fh:
        return d, json.load(fh)


def all_bench_cases():
    need_bench()
    out = []
    for kind in sorted(os.listdir(BENCH)):
        kd = os.path.join(BENCH, kind)
        if not os.path.isdir(kd):
            continue
        for case in sorted(os.listdir(kd)):
            if os.path.isfile(os.path.join(kd, case, "meta.json")):
                out.append(kind + "/" + case)
    return out


def write_tree(root, files):
    for rel, text in files.items():
        p = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)


def reference_cli(tree, files, at=AT, sev="High"):
    """I-1's reference: the public CLI (`python -m isocheck`) at the tree root, the vendored package on PYTHONPATH."""
    env = dict(os.environ, PYTHONPATH=VENDOR)
    env.pop("PYTHONSAFEPATH", None)
    p = subprocess.run([PY, "-B"] + launcher.reference_command(PY, VENDOR, files, at, sev)[1:], cwd=tree, env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout


def parse_outputs(path):
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    out, i = {}, 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([a-z-]+)<<(ghadelimiter_[0-9a-f]+)$", line)
        if m:
            j = lines.index(m.group(2), i + 1)
            out[m.group(1)] = "\n".join(lines[i + 1:j])
            i = j + 1
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
        i += 1
    return out


class Scan:
    """One run of `wrapper scan` in-process, with a temporary workspace and runner temp."""

    def __init__(self, files=None, tree_sub="", python=None, **inputs):
        self.tmp = tempfile.mkdtemp(prefix="ic-t2-")
        self.ws = os.path.join(self.tmp, "ws")
        self.tree = os.path.join(self.ws, tree_sub) if tree_sub else self.ws
        os.makedirs(self.tree)
        write_tree(self.tree, files or {})
        self.rt = os.path.join(self.tmp, "rt")
        os.makedirs(self.rt)
        self.env = {"GITHUB_WORKSPACE": self.ws, "RUNNER_TEMP": self.rt,
                    "GITHUB_OUTPUT": os.path.join(self.tmp, "output.txt"),
                    "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "summary.md"), "PATH": os.environ.get("PATH", "")}
        if tree_sub:
            self.env["IC_PATH"] = tree_sub
        for k, v in inputs.items():
            self.env["IC_" + k.upper()] = v
        self.python = python or PY

    def run(self, clock=lambda: AT):
        buf = io.StringIO()
        gh_env = {k: self.env[k] for k in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
        with contextlib.redirect_stdout(buf), mock.patch.dict(os.environ, gh_env):
            self.code, self.record = entry.scan(self.env, clock=clock, python=self.python, tier="free", lic=LICENCE_T5)
        self.log = buf.getvalue()
        self.outputs = parse_outputs(self.env["GITHUB_OUTPUT"]) if os.path.exists(self.env["GITHUB_OUTPUT"]) else {}
        self.summary = ""
        if os.path.exists(self.env["GITHUB_STEP_SUMMARY"]):
            with open(self.env["GITHUB_STEP_SUMMARY"], encoding="utf-8") as fh:
                self.summary = fh.read()
        return self

    @property
    def reports(self):
        return os.path.join(self.rt, "isocheck-out", "reports")

    def annotations(self):
        return [l for l in self.log.splitlines() if l.startswith(("::error", "::warning", "::notice"))]

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class ScanCase(unittest.TestCase):
    def scan(self, files=None, **kw):
        s = Scan(files, **kw).run()
        self.addCleanup(s.cleanup)
        return s


# ================================================================================================== launcher (§2.3)
class TestLauncher(ScanCase):
    def test_command_always_explicit_and_never_indeterminate(self):
        cmd = launcher.command("py", VENDOR, ["a.yaml", "b.yaml"], AT, "Medium")
        self.assertEqual(cmd[:7], ["py", "-E", "-s", "-B", "-X", "utf8", "-c"])
        self.assertEqual(cmd[8], os.path.abspath(VENDOR))
        args = cmd[9:]
        self.assertIn("--json", args)
        self.assertEqual(args[args.index("--snapshots") + 1], os.path.join(os.path.abspath(VENDOR), "snapshots"))
        self.assertEqual(args[args.index("--analyzed-at") + 1], AT)
        self.assertEqual(args[args.index("--fail-severity") + 1], "Medium")
        self.assertEqual(args[args.index("--") + 1:], ["a.yaml", "b.yaml"])
        self.assertFalse(any(a.startswith("--indeterminate") for a in cmd))
        self.assertNotIn('"', launcher.LAUNCHER)
        # nothing but sys is imported before sys.path[0] is replaced
        head = launcher.LAUNCHER.split("sys.path[0] = v;")[0]
        self.assertEqual(re.findall(r"import (\w+)", head), ["sys"])

    def test_child_env_drops_action_variables(self):
        env = launcher.child_env({"IC_TARGETS": "x", "IC_LICENCE_KEY_GIVEN": "true", "PATH": "/bin", "HOME": "/h"})
        self.assertEqual(env, {"PATH": "/bin", "HOME": "/h"})

    def test_sys_path_is_vendor_first_and_no_tree(self):
        """A stand-in vendor dir whose isocheck.cli prints sys.path and where yaml came from."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        fake = os.path.join(tmp, "vendor")
        os.makedirs(os.path.join(fake, "isocheck"))
        shutil.copytree(os.path.join(VENDOR, "yaml"), os.path.join(fake, "yaml"))
        write_tree(fake, {"isocheck/__init__.py": "", "isocheck/cli.py": (
            "import json, os, sys, yaml\n"
            "def main(argv):\n"
            "    print(json.dumps({'path': sys.path, 'cwd': os.getcwd(), 'yaml': yaml.__file__, 'argv': argv}))\n"
            "    return 0\n")})
        tree = os.path.join(tmp, "tree")
        os.makedirs(tree)
        p = subprocess.run(launcher.command(PY, fake, ["compose.yaml"], AT, "High"), cwd=tree,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=launcher.child_env(os.environ))
        self.assertEqual(p.returncode, 0, p.stderr)
        got = json.loads(p.stdout)
        self.assertEqual(os.path.realpath(got["cwd"]), os.path.realpath(tree))
        self.assertEqual(got["path"][0], os.path.abspath(fake))
        self.assertNotIn("", got["path"])
        self.assertNotIn(got["cwd"], got["path"])
        self.assertNotIn(os.path.realpath(tree), [os.path.realpath(x) for x in got["path"] if x])
        self.assertTrue(got["yaml"].startswith(os.path.join(os.path.abspath(fake), "yaml")))
        self.assertEqual(got["argv"], launcher.detector_args(os.path.abspath(fake), ["compose.yaml"], AT, "High"))

    def test_i1_byte_identical_to_public_cli_on_every_bench_case(self):
        need_bench()
        cases = all_bench_cases()
        self.assertGreaterEqual(len(cases), 48)
        for rel in cases:
            d, meta = bench_case(rel)
            for at in (AT, "2027-03-19"):
                with self.subTest(case=rel, at=at):
                    res = launcher.run(VENDOR, d, meta["files"], at, "High")
                    code, out = reference_cli(d, meta["files"], at)
                    self.assertEqual(res["kind"], "verdict")
                    self.assertEqual(res["code"], code)
                    self.assertEqual(res["stdout"], out)

    def test_planted_modules_and_snapshots_in_tree_are_not_used(self):
        need_bench()
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        marker = os.path.join(tmp, "imported")
        os.makedirs(marker)
        clean = os.path.join(tmp, "clean")
        d, meta = bench_case("dockerfile/df-a1-sandbox-template")   # binds the docker-sandboxes snapshot
        shutil.copytree(d, clean)
        planted = os.path.join(tmp, "planted")
        shutil.copytree(d, planted)
        bomb = ("import os\nopen(os.path.join(%r, %r), 'w').close()\nraise SystemExit(99)\n")
        mods = ["yaml.py", "isocheck/__init__.py", "isocheck/cli.py", "json.py", "argparse.py", "datetime.py",
                "hashlib.py", "dataclasses.py", "sitecustomize.py", "usercustomize.py", "typing.py", "enum.py"]
        write_tree(planted, {m: bomb % (marker, m.replace("/", "_")) for m in mods})
        # a customer snapshots/ dir that would change the verdict if it were read
        with open(os.path.join(VENDOR, "snapshots", "docker-sandboxes-2026-11-18.json"), encoding="utf-8") as fh:
            snap = json.load(fh)
        snap["retrieved_at"] = "2020-01-01"
        write_tree(planted, {"snapshots/docker-sandboxes-2026-11-18.json": json.dumps(snap)})
        a = launcher.run(VENDOR, clean, meta["files"], AT, "High")
        b = launcher.run(VENDOR, planted, meta["files"], AT, "High")
        self.assertEqual(a["kind"], "verdict")
        self.assertEqual(b["kind"], "verdict", b.get("message"))
        self.assertEqual(a["stdout"], b["stdout"])
        self.assertFalse(b["verdict"]["snapshots_used"][0]["stale"])
        self.assertEqual(os.listdir(marker), [])
        # control: the -m form at the tree root does import the planted package (so the test can see it)
        env = dict(os.environ, PYTHONPATH=VENDOR)
        p = subprocess.run([PY, "-B", "-m", "isocheck", "Dockerfile", "--json"], cwd=planted, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(p.returncode, 99)
        self.assertNotEqual(os.listdir(marker), [])
        # control: without --snapshots the CLI reads the tree's snapshots/ (why the wrapper always passes it)
        p = subprocess.run([PY, "-B", "-c", "import sys; sys.path[0] = %r; from isocheck.cli import main; "
                            "sys.exit(main(sys.argv[1:]))" % VENDOR, "Dockerfile", "--json", "--analyzed-at", AT],
                           cwd=planted, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=launcher.child_env(os.environ))
        self.assertTrue(json.loads(p.stdout)["snapshots_used"][0]["stale"])

    def test_indeterminate_keeps_exit_code_3_in_json(self):
        need_bench()
        d, meta = bench_case("devcontainer/dc-a1-firewall-shape")
        res = launcher.run(VENDOR, d, meta["files"], AT, "High")
        self.assertEqual((res["kind"], res["code"], res["verdict"]["exit_code"]), ("verdict", 3, 3))

    def test_input_errors_are_exit_2_without_verdict(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        write_tree(tmp, {"compose.yaml": "services: [\n", "notes.txt": "x"})
        for files in (["missing.yaml"], ["compose.yaml"], ["notes.txt"]):
            with self.subTest(files=files):
                res = launcher.run(VENDOR, tmp, files, AT, "High")
                self.assertEqual((res["kind"], res["code"], res["stdout"]), ("input-error", 2, b""))
                self.assertTrue(res["message"].startswith("isocheck:"))

    def test_file_name_starting_with_dash(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        write_tree(tmp, {"-agent.yaml": S3_BASE})
        res = launcher.run(VENDOR, tmp, ["-agent.yaml"], AT, "High")
        self.assertEqual(res["kind"], "verdict")
        self.assertEqual(res["verdict"]["inputs"][0]["path"], "-agent.yaml")

    def test_garbage_from_detector_is_internal(self):
        """Action fix (ACTION-AUDIT.md A-1): a detector that ran and printed no verdict is the target's input error
        ("crash"); only a detector that could not be started is "internal"."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        fake = os.path.join(tmp, "fakepy")
        write_tree(tmp, {"fakepy": "#!/bin/sh\necho not-json\nexit 1\n"})
        os.chmod(fake, 0o755)
        res = launcher.run(VENDOR, tmp, ["compose.yaml"], AT, "High", python=fake)
        self.assertEqual((res["kind"], res["code"], res["crash"]), ("input-error", 1, True))
        res = launcher.run(VENDOR, tmp, ["compose.yaml"], AT, "High", python=os.path.join(tmp, "nope"))
        self.assertEqual((res["kind"], res["code"]), ("internal", None))

    def test_one_process_per_target(self):
        """Two targets in one tree: each report equals the detector run on that target alone, not a merged run."""
        s = self.scan({"a/compose.yaml": S3_BASE, "b/compose.yaml": S3_OVERRIDE},
                      targets="a: a/compose.yaml\nb: b/compose.yaml\n")
        self.assertEqual(s.code, 0)
        for n, f in ((1, "a/compose.yaml"), (2, "b/compose.yaml")):
            with open(os.path.join(s.reports, "%d.json" % n), "rb") as fh:
                self.assertEqual(fh.read(), reference_cli(s.tree, [f])[1])
        merged = reference_cli(s.tree, ["a/compose.yaml", "b/compose.yaml"])
        self.assertEqual(merged[0], 1)   # composed together they would be a regression; separately they are not


# ================================================================================================== select (§4)
class TestTargetsInput(unittest.TestCase):
    def test_parse(self):
        got = selection.parse_targets("agent-devcontainer: .devcontainer/devcontainer.json\n\n"
                                      "  stack :  compose.yaml   compose.agent.yaml  \nmy target: Dockerfile\n")
        self.assertEqual(got, [{"name": "agent-devcontainer", "files": [".devcontainer/devcontainer.json"]},
                               {"name": "stack", "files": ["compose.yaml", "compose.agent.yaml"]},
                               {"name": "my target", "files": ["Dockerfile"]}])

    def test_errors(self):
        bad = {
            "dup": "a: x.yaml\nb: y.yaml\na: z.yaml\n",
            "no colon": "x.yaml\n",
            "empty name": ": x.yaml\n",
            "no path": "a:\n",
            "absolute": "a: /etc/compose.yaml\n",
            "home": "a: ~/compose.yaml\n",
            "leaves": "a: sub/../../compose.yaml\n",
            "root": "a: .\n",
            "windows": "a: C:/x/compose.yaml\n",
        }
        for why, text in bad.items():
            with self.subTest(why=why):
                with self.assertRaises(selection.TargetsError) as cm:
                    selection.parse_targets(text)
                self.assertEqual(len(cm.exception.args[0]), 1)
        with self.assertRaises(selection.TargetsError) as cm:
            selection.parse_targets("a: x.yaml\na: y.yaml\nb\n")
        self.assertEqual(len(cm.exception.args[0]), 2)   # every problem is reported

    def test_paths_kept_as_written(self):
        self.assertEqual(selection.parse_targets("a: ./compose.yaml sub/../compose.yaml")[0]["files"],
                         ["./compose.yaml", "sub/../compose.yaml"])


class TestDiscovery(ScanCase):
    def test_rules(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        write_tree(tmp, {
            ".devcontainer/devcontainer.json": "{}", ".devcontainer.json": "{}",
            ".devcontainer/b/devcontainer.json": "{}", ".devcontainer/a/devcontainer.json": "{}",
            ".devcontainer/a/deep/devcontainer.json": "{}", ".devcontainer/c/other.json": "{}",
            "sub/.devcontainer/devcontainer.json": "{}",
            "compose.yml": "services: {}\n", "docker-compose.yaml": "services: {}\n",
            "docker-compose.override.yml": "services: {}\n", "compose.override.yaml": "services: {}\n",
            "Dockerfile": "FROM alpine\n", "sub/compose.yaml": "services: {}\n",
        })
        self.assertEqual([d["files"] for d in selection.discover_devcontainers(tmp)],
                         [[".devcontainer/devcontainer.json"], [".devcontainer.json"],
                          [".devcontainer/a/devcontainer.json"], [".devcontainer/b/devcontainer.json"]])
        self.assertEqual(selection.discover_compose(tmp)["files"], ["compose.yml", "compose.override.yaml"])

    def test_compose_order_and_override_order(self):
        for present, want in (
                (["docker-compose.yml", "docker-compose.yaml"], ["docker-compose.yaml"]),
                (["compose.yaml", "docker-compose.override.yml"], ["compose.yaml", "docker-compose.override.yml"]),
                (["compose.override.yaml"], None),          # an override alone is not a Compose target
                (["Compose.yaml"], None)):                   # exact names only (case included)
            with self.subTest(present=present):
                tmp = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
                write_tree(tmp, {p: "services: {}\n" for p in present})
                got = selection.discover_compose(tmp)
                self.assertEqual(got and got["files"], want)

    def test_standalone_dockerfile_not_discovered(self):
        s = self.scan({"Dockerfile": "FROM alpine\nUSER root\n"})
        self.assertEqual((s.code, s.record["targets"]), (0, []))
        self.assertIn("No target was found", s.summary)
        self.assertIn("A Dockerfile on its own is not discovered", s.summary)
        self.assertEqual(s.outputs["report-paths"], "")
        self.assertEqual(os.listdir(s.reports), [])

    def test_compose_already_composed_by_devcontainer_is_skipped(self):
        dc = '{"dockerComposeFile": "../compose.yaml", "service": "agent"}\n'
        s = self.scan({".devcontainer/devcontainer.json": dc, "compose.yaml": S3_BASE})
        self.assertEqual([t["name"] for t in s.record["targets"]], [".devcontainer/devcontainer.json"])
        self.assertEqual([(k["name"], k["reason"]) for k in s.record["skipped"]], [("compose.yaml", "duplicate")])
        self.assertIn("already composed by the devcontainer target .devcontainer/devcontainer.json", s.summary)
        # with the default override present the devcontainer does not cover both files: the Compose target runs
        s = self.scan({".devcontainer/devcontainer.json": dc, "compose.yaml": S3_BASE,
                       "compose.override.yaml": S3_OVERRIDE})
        self.assertEqual([t["files"] for t in s.record["targets"]],
                         [[".devcontainer/devcontainer.json"], ["compose.yaml", "compose.override.yaml"]])
        self.assertEqual(s.code, 1)

    def test_compose_order_of_running(self):
        s = self.scan({"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE,
                       ".devcontainer.json": '{"image": "alpine"}\n'})
        self.assertEqual([(t["n"], t["name"]) for t in s.record["targets"]],
                         [(1, ".devcontainer.json"), (2, "compose.yaml")])

    def test_limit_20_discovered(self):
        files = {".devcontainer/d%02d/devcontainer.json" % i: '{"image": "alpine"}\n' for i in range(22)}
        files["compose.yaml"] = S3_BASE
        s = self.scan(files)
        self.assertEqual(len(s.record["targets"]), 20)
        self.assertEqual(s.record["targets"][-1]["name"], ".devcontainer/d19/devcontainer.json")
        self.assertEqual([k["name"] for k in s.record["skipped"]],
                         [".devcontainer/d20/devcontainer.json", ".devcontainer/d21/devcontainer.json",
                          "compose.yaml"])
        self.assertEqual({k["reason"] for k in s.record["skipped"]}, {"over-limit"})
        self.assertEqual(len(s.outputs["report-paths"].split("\n")), 20)
        self.assertIn("over the limit of 20 discovered targets", s.summary)

    def test_explicit_targets_limited_too(self):
        # owner's decision (T-3 session): the limit is per tree, so it also covers `targets`; the rest are recorded
        files = {"c%02d.yaml" % i: S3_BASE for i in range(22)}
        s = self.scan(files, targets="\n".join("t%d: c%02d.yaml" % (i, i) for i in range(22)))
        self.assertEqual([t["name"] for t in s.record["targets"]], ["t%d" % i for i in range(20)])
        self.assertEqual([(k["name"], k["reason"]) for k in s.record["skipped"]],
                         [("t20", "over-limit"), ("t21", "over-limit")])
        self.assertEqual(len(s.outputs["report-paths"].split("\n")), 20)
        self.assertIn("over the limit of 20 targets per tree", s.summary)


# ================================================================================================== outputs (§5.2)
class TestOutputs(ScanCase):
    def test_reports_numbered_byte_identical_and_old_ones_removed(self):
        s = Scan({"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE, "x/Dockerfile": "FROM alpine\n"},
                 targets="stack: compose.yaml compose.override.yaml\ndf: x/Dockerfile\n")
        self.addCleanup(s.cleanup)
        os.makedirs(s.reports)
        write_tree(s.reports, {"7.json": "old", "keep.txt": "mine", "3.json.bak": "mine"})
        s.run()
        self.assertEqual(sorted(os.listdir(s.reports)), ["1.json", "2.json", "3.json.bak", "keep.txt"])
        self.assertEqual(s.outputs["report-paths"].split("\n"),
                         [os.path.join(s.reports, "1.json"), os.path.join(s.reports, "2.json")])
        with open(os.path.join(s.reports, "1.json"), "rb") as fh:
            self.assertEqual(fh.read(), reference_cli(s.tree, ["compose.yaml", "compose.override.yaml"])[1])
        with open(os.path.join(s.reports, "2.json"), "rb") as fh:
            self.assertEqual(fh.read(), reference_cli(s.tree, ["x/Dockerfile"])[1])

    def test_step_outputs(self):
        s = self.scan({"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE})
        self.assertEqual(s.outputs["licence-state"], "FREE_UNCONFIGURED")
        self.assertEqual(s.outputs["exit-code"], "1")
        self.assertEqual(s.outputs["analyzed-at"], AT)
        self.assertEqual((s.outputs["finding-count"], s.outputs["indeterminate-count"]), ("1", "0"))
        self.assertEqual((s.outputs["sarif-path"], s.outputs["junit-path"]), ("", ""))   # T-5: free, none written
        self.assertIn("has not been set up for sale yet", s.summary)

    def test_analyzed_at_default_is_the_clock_and_input_overrides(self):
        s = Scan({"compose.yaml": S3_BASE}).run(clock=lambda: "2030-01-02")
        self.addCleanup(s.cleanup)
        self.assertEqual(s.outputs["analyzed-at"], "2030-01-02")
        self.assertEqual(s.record["targets"][0]["verdict"]["analyzed_at"], "2030-01-02")
        s = Scan({"compose.yaml": S3_BASE}, analyzed_at="2026-11-30").run(clock=lambda: "2030-01-02")
        self.addCleanup(s.cleanup)
        self.assertEqual(s.record["targets"][0]["verdict"]["analyzed_at"], "2026-11-30")

    def test_summary_contents(self):
        need_bench()
        d, meta = bench_case("dockerfile/df-a1-sandbox-template")
        files = {"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE}
        with open(os.path.join(d, "Dockerfile"), encoding="utf-8") as fh:
            files["sandbox/Dockerfile"] = fh.read()
        d2, _m = bench_case("devcontainer/dc-a1-firewall-shape")
        for n in ("devcontainer.json", "Dockerfile"):
            with open(os.path.join(d2, n), encoding="utf-8") as fh:
                files["fw/" + n] = fh.read()
        s = self.scan(files, targets="stack: compose.yaml compose.override.yaml\nsandbox: sandbox/Dockerfile\n"
                                     "fw: fw/devcontainer.json\n", analyzed_at="2027-03-19")
        t = s.summary
        self.assertIn("| 1 | stack | compose.yaml, compose.override.yaml | PASS | PASS | **FINDING** | PASS | PASS "
                      "| FINDING | 1 |", t)
        self.assertIn("| S3 | Egress default posture | **FINDING** | High |", t)
        self.assertIn("- egress.mode=open", t)
        self.assertIn("- composition regression on egress: isolated by compose.yaml, weakened by "
                      "compose.override.yaml", t)
        # snapshot bound, its age and staleness (2027-03-19 is the first stale day, R-7)
        self.assertIn("| docker-sandboxes | ", t)
        self.assertRegex(t, r"\| 2026-11-18 \| 121 \| 120 \| 2027-03-19 \| \*\*STALE\*\* \|")
        # INDETERMINATE facts and note, class_notes
        fw = s.record["targets"][2]["verdict"]
        ind = [f for f in fw["findings"] if f["verdict"] == "INDETERMINATE"]
        self.assertTrue(ind)
        self.assertIn("**S3 Egress default posture — INDETERMINATE**", t)
        self.assertIn("- note: " + render.gh.md(ind[0]["note"]), t)
        self.assertTrue(fw["class_notes"])
        self.assertIn("Notes on classes that pass:", t)
        for c, note in fw["class_notes"].items():
            self.assertIn("- %s — %s" % (c, render.gh.md(note)), t)
        self.assertIn("**Result: exit 1**", t)
        s2 = self.scan(files, targets="sandbox: sandbox/Dockerfile\n", analyzed_at="2027-03-18")
        self.assertRegex(s2.summary, r"\| 2026-11-18 \| 120 \| 120 \| 2027-03-19 \| no \|")

    def test_annotations(self):
        need_bench()
        d, _m = bench_case("compose/c-s4-homebind")
        files = {"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE}
        for n in os.listdir(d):
            if n != "meta.json":
                with open(os.path.join(d, n), encoding="utf-8") as fh:
                    files["home/" + n] = fh.read()
        d2, m2 = bench_case("devcontainer/dc-a1-firewall-shape")
        for n in ("devcontainer.json", "Dockerfile"):
            with open(os.path.join(d2, n), encoding="utf-8") as fh:
                files["fw/" + n] = fh.read()
        homefiles = " ".join("home/" + f for f in bench_case("compose/c-s4-homebind")[1]["files"])
        s = self.scan(files, tree_sub="repo",
                      targets="stack: compose.yaml compose.override.yaml\nhome: %s\nfw: fw/devcontainer.json\n"
                              % homefiles)
        ann = s.annotations()
        # S3 High >= fail-severity High -> error, on the override's network_mode line, path from the workspace
        self.assertIn("::error title=IsoCheck S3 FINDING (High) - stack%3A Egress default posture,"
                      "file=repo/compose.override.yaml,line=3::", "\n".join(ann))
        # S4 Medium < High -> warning
        self.assertTrue(any(a.startswith("::warning title=IsoCheck S4 FINDING (Medium) - home") for a in ann), ann)
        # INDETERMINATE -> warning, located by provenance.evidence (no winning_source) on the hook's line
        ind = [a for a in ann if a.startswith("::warning title=IsoCheck S3 INDETERMINATE")]
        self.assertEqual(len(ind), 1, ann)
        with open(os.path.join(s.tree, "fw", "devcontainer.json"), encoding="utf-8") as fh:
            want = next(n for n, l in enumerate(fh.read().split("\n"), 1) if "postStartCommand" in l)
        self.assertIn(",file=repo/fw/devcontainer.json,line=%d::" % want, ind[0])
        self.assertGreater(want, 1)
        # with fail-severity Medium the S4 finding is an error
        s = self.scan(files, tree_sub="repo", targets="home: %s\n" % homefiles, fail_severity="Medium")
        self.assertTrue(any(a.startswith("::error title=IsoCheck S4 FINDING (Medium)") for a in s.annotations()))
        self.assertEqual(s.code, 1)

    def test_location(self):
        v = {"inputs": [], "effective_posture": {"sources": []}}
        self.assertEqual(location.locate("/nonexistent", v, {"provenance": {"winning_source": "vendor:x"}},
                                         ["Dockerfile"]), ("Dockerfile", 1, "fallback-target-file"))
        self.assertEqual(location.norm(".devcontainer/../compose.yaml"), "compose.yaml")
        self.assertIsNone(location.norm("../x"))
        self.assertEqual(location.locator_key("services.agent.volumes[2]", "c.yaml"), ("key", "volumes"))
        self.assertEqual(location.locator_key("Dockerfile:12", "Dockerfile"), ("line", 12))
        self.assertEqual(location.locator_key(".devcontainer/devcontainer.json:capAdd",
                                              ".devcontainer/devcontainer.json"), ("key", "capAdd"))
        self.assertEqual(location.locator_key("services.agent.networks (internal)", "c.yaml"), ("key", "networks"))
        self.assertEqual(location.locator_key("Dockerfile:2 (stage 0 ARG)", "Dockerfile"), ("line", 2))
        P = location.primary
        self.assertEqual(P({"winning_source": "a.yaml", "locator": "services.x.privileged"}),
                         ("a.yaml", "services.x.privileged"))
        self.assertEqual(P({"evidence": [{"key": "K", "locator": "services.agent.environment", "source": "c.yaml"}]}),
                         ("c.yaml", "services.agent.environment"))
        self.assertEqual(P({"evidence": [{"hook": "postStartCommand", "locator": ".dc/devcontainer.json:postStartCommand"}]}),
                         (".dc/devcontainer.json", ".dc/devcontainer.json:postStartCommand"))
        self.assertEqual(P({"user": {"locator": "Dockerfile:2", "winning_source": "Dockerfile"}}),
                         ("Dockerfile", "Dockerfile:2"))
        self.assertEqual(P({}), (None, None))

    def test_location_on_bench_lines(self):
        """Each provenance shape lands on the line of the file that holds the setting."""
        need_bench()
        for rel, cls, needle in (("compose/c-s2-env", "S2", "environment"), ("compose/c-s4-homebind", "S4", "volumes"),
                                 ("devcontainer/dc-s1-hostnet", "S1", "runArgs"),
                                 ("devcontainer/dc-s1-hostnet", "S5", "runArgs"),
                                 ("dockerfile/d-s5-userroot", "S5", "USER"), ("dockerfile/d-s2-arg", "S2", "ARG")):
            with self.subTest(case=rel, cls=cls):
                d, meta = bench_case(rel)
                v = launcher.run(VENDOR, d, meta["files"], AT, "High")["verdict"]
                f = next(x for x in v["findings"] if x["class"] == cls)
                path, line, method = location.locate(d, v, f, meta["files"])
                with open(os.path.join(d, path), encoding="utf-8") as fh:
                    self.assertIn(needle, fh.read().split("\n")[line - 1])
                self.assertIn(method, ("locator-key-search", "locator-line"))

    def test_text_from_files_cannot_inject(self):
        evil = ("services:\n  agent:\n    image: alpine\n"
                "    # isolated sandbox | no egress ::error::x <img src=x> `code` [l](http://x)\n"
                "    network_mode: bridge\n")
        s = self.scan({"compose.yaml": evil, "x\n::warning::y.yaml": "services: {}\n"},
                      targets="a|b,c=d %0A: compose.yaml\n")
        cmds = [l for l in s.log.splitlines() if l.startswith("::")]
        self.assertTrue(cmds)
        for line in cmds:   # every command is one of ours; text from files cannot start a line or add a property
            self.assertRegex(line, r"^::(error|warning) title=IsoCheck[^:]*?(,file=[^,:]*,line=[0-9]+)?::")
        self.assertIn("a|b%2Cc=d %250A", s.log)
        self.assertNotIn("<img", s.summary)
        self.assertIn("a\\|b", s.summary)
        self.assertNotIn("[l](http", s.summary)
        self.assertIn("\\[l\\](http", s.summary)

    def test_class_titles_match_detector(self):
        with open(os.path.join(VENDOR, "isocheck", "severity.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        titles = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                      and getattr(n.targets[0], "id", "") == "CLASS_TITLE")
        self.assertEqual(titles, render.CLASS_TITLE)


# ================================================================================================== exit code (§9.4)
class TestExitCodeTable(unittest.TestCase):
    D = {"indeterminate": "warn", "on_input_error": "fail", "on_error": "warn"}

    def t(self, kind, code):
        return {"result": {"kind": kind, "code": code}}

    def test_heaviest_order(self):
        for codes, want in (([0, 3, 1, 2], 2), ([0, 3, 1], 1), ([3, 0], 3), ([0, 0], 0), ([], 0)):
            self.assertEqual(exitcode.heaviest(codes), want)

    def test_defaults(self):
        v = lambda c: self.t("verdict", c)  # noqa: E731
        cases = [([v(0)], 0), ([v(1)], 1), ([v(3)], 0), ([self.t("input-error", 2)], 2),
                 ([v(3), v(1)], 1), ([v(1), self.t("input-error", 2)], 2), ([self.t("internal", 1)], 0)]
        for targets, want in cases:
            self.assertEqual(exitcode.action_code(targets, self.D), want, targets)

    def test_settings(self):
        v = lambda c: self.t("verdict", c)  # noqa: E731
        self.assertEqual(exitcode.action_code([v(3)], dict(self.D, indeterminate="fail")), 3)
        self.assertEqual(exitcode.action_code([v(3), v(1)], dict(self.D, indeterminate="fail")), 1)
        self.assertEqual(exitcode.action_code([self.t("input-error", 2), v(1)], dict(self.D, on_input_error="warn")),
                         1)
        self.assertEqual(exitcode.action_code([self.t("input-error", 2)], dict(self.D, on_input_error="warn")), 0)
        self.assertEqual(exitcode.action_code([self.t("internal", 1)], dict(self.D, on_error="fail")), 2)
        self.assertEqual(exitcode.action_code([v(1), v(3)], self.D, report_only=True), 0)
        self.assertEqual(exitcode.action_code([v(1), self.t("input-error", 2)], self.D, report_only=True), 2)
        self.assertEqual(exitcode.action_code([], self.D, stopped=True), 2)
        self.assertEqual(exitcode.detector_code([v(3), self.t("internal", 1), v(0)]), 3)


class TestExitCodeRuns(ScanCase):
    def test_indeterminate_warn_and_fail(self):
        need_bench()
        d, _m = bench_case("devcontainer/dc-a1-firewall-shape")
        files = {}
        for n in ("devcontainer.json", "Dockerfile"):
            with open(os.path.join(d, n), encoding="utf-8") as fh:
                files[".devcontainer/" + n] = fh.read()
        s = self.scan(files)
        self.assertEqual((s.code, s.outputs["exit-code"], s.outputs["indeterminate-count"]), (0, "3", "1"))
        self.assertIn("INDETERMINATE only: not failing (indeterminate: warn)", s.log)
        with open(s.outputs["report-paths"], encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["exit_code"], 3)   # the JSON keeps 3
        s = self.scan(files, indeterminate="fail")
        self.assertEqual(s.code, 3)

    def test_input_error_target(self):
        s = self.scan({"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE},
                      targets="bad: missing.yaml\nstack: compose.yaml compose.override.yaml\n")
        self.assertEqual((s.code, s.outputs["exit-code"]), (2, "2"))
        self.assertEqual(s.outputs["report-paths"], os.path.join(s.reports, "2.json"))
        self.assertIn("target 1 (bad): input error", s.log)
        s = self.scan({"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE}, on_input_error="warn",
                      targets="bad: missing.yaml\nstack: compose.yaml compose.override.yaml\n")
        self.assertEqual((s.code, s.outputs["exit-code"]), (1, "2"))

    def test_invalid_inputs_stop_before_the_detector(self):
        for kw in ({"targets": "a: x.yaml\na: y.yaml\n"}, {"fail_severity": "high"}, {"indeterminate": "ignore"},
                   {"analyzed_at": "2026-02-30"}, {"analyzed_at": "2026-1-5"}, {"mode": "audit"},
                   {"on_error": "x"}, {"path": "nope"}):
            with self.subTest(**kw):
                s = self.scan({"compose.yaml": S3_BASE}, **kw)
                self.assertEqual((s.code, s.outputs["exit-code"], s.record["targets"]), (2, "2", []))
                self.assertIn("Invalid input; nothing was scanned (exit 2).", s.summary)

    def test_manifest_mismatch_does_not_run_the_detector(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        bad = os.path.join(tmp, "vendor")
        shutil.copytree(VENDOR, bad)
        with open(os.path.join(bad, "isocheck", "engine.py"), "ab") as fh:
            fh.write(b"\n")
        calls = []
        real_vendor, real_run = entry.VENDOR, launcher.run
        entry.VENDOR = bad
        launcher.run = lambda *a, **k: calls.append(a)
        try:
            s = self.scan({"compose.yaml": S3_BASE}, on_error="warn", on_input_error="warn")
        finally:
            entry.VENDOR, launcher.run = real_vendor, real_run
        self.assertEqual((s.code, s.outputs["exit-code"], calls), (2, "2", []))
        self.assertFalse(os.path.exists(s.reports))
        self.assertIn("do not match vendor/MANIFEST.json", s.summary)

    def test_report_only_when_free_asks_for_diff_or_org(self):
        files = {"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE}
        s = self.scan(files, mode="diff")
        self.assertEqual((s.code, s.outputs["exit-code"]), (0, "1"))
        self.assertIn("mode: diff is a paid feature", s.log)
        s = self.scan(files, mode="org", targets="x: missing.yaml\n")
        self.assertEqual(s.code, 2)

    def test_internal_error_on_error(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        fake = os.path.join(tmp, "fakepy")
        write_tree(tmp, {"fakepy": "#!/bin/sh\necho Traceback >&2\nexit 1\n"})
        os.chmod(fake, 0o755)
        # Action fix (A-1): a detector that ran and stopped without a verdict is the target's input error: 2 by
        # default (on-input-error: fail), 0 and a warning with on-input-error: warn; on-error does not apply
        s = self.scan({"compose.yaml": S3_BASE}, python=fake)
        self.assertEqual((s.code, s.outputs["exit-code"]), (2, "2"))
        self.assertIn("input error: the detector stopped on this target's files without a verdict", s.log)
        s = self.scan({"compose.yaml": S3_BASE}, python=fake, on_input_error="warn")
        self.assertEqual(s.code, 0)
        # a detector that cannot be started is still an internal error (on-error)
        s = self.scan({"compose.yaml": S3_BASE}, python=os.path.join(tmp, "nope"))
        self.assertEqual((s.code, s.outputs["exit-code"]), (0, "0"))
        self.assertIn("no verdict (internal error)", s.log)
        s = self.scan({"compose.yaml": S3_BASE}, python=os.path.join(tmp, "nope"), on_error="fail")
        self.assertEqual(s.code, 2)


class TestActionYml(unittest.TestCase):
    def test_scan_step(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed for the test interpreter")
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        steps = doc["runs"]["steps"]
        # T-5: the licence steps come between the vendor check and the scan (tests/test_t5_wiring.py checks them)
        self.assertEqual([s["id"] for s in steps], ["py", "vendor-check", "init", "licence-prep", "cache-restore",
                                                    "licence", "cache-save", "scan", "cleanup"])
        scan = steps[7]
        self.assertIn('-E -s -B -X utf8 -m wrapper scan --work "$IC_WORK" --tier "${IC_TIER:-free}"', scan["run"])
        self.assertNotIn("inputs.licence-key }}", json.dumps(scan))       # the key itself is never passed
        for k, v in doc["outputs"].items():
            self.assertIn("steps.scan.outputs.%s" % k, v["value"])
        for name in ("IC_MODE", "IC_PATH", "IC_TARGETS", "IC_FAIL_SEVERITY", "IC_INDETERMINATE", "IC_ANALYZED_AT",
                     "IC_OUT_DIR", "IC_HEAD_PATH", "IC_ON_INPUT_ERROR", "IC_ON_ERROR"):
            self.assertEqual(set(entry.ENV.values()) >= {name}, True)
            self.assertIn(name, scan["env"])

    def test_no_indeterminate_flag_anywhere_in_wrapper(self):
        for n in os.listdir(os.path.join(ACTION, "wrapper")):
            if n.endswith(".py"):
                with open(os.path.join(ACTION, "wrapper", n), encoding="utf-8") as fh:
                    src = fh.read()
                self.assertNotRegex(src, r"['\"]--indeterminate['\"]", n)



# ======================================================================================= Windows stdio (T-12 fix)
# A verdict with characters outside the Latin-1 code page (U+2192 and Japanese in the isolation claim the detector
# quotes) and one with a character inside it (U+00E9). Not taken from bench/, so these run in the Action repository.
OUTSIDE_CODE_PAGE = {"compose.yaml": "services:\n  agent:\n    image: alpine\n"
                                     "    # isolated sandbox → no external egress テスト\n"
                                     "    network_mode: bridge\n"}
INSIDE_CODE_PAGE = {"compose.yaml": "services:\n  agent:\n    image: alpine\n"
                                    "    # isolated sandbox café - no external egress\n    network_mode: bridge\n"}
LOCALE = "en_US.ISO8859-1"


def non_utf8_locale():
    """The environment additions for a Latin-1 locale, or None when the locale is not available here."""
    env = {"LC_ALL": LOCALE, "LANG": LOCALE}
    probe = subprocess.run([PY, "-E", "-c", "import sys; print(sys.stdout.encoding)"], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, env=dict(os.environ, **env))
    return env if probe.stdout.strip().lower().replace("-", "") in ("iso88591", "latin1") else None


def without_utf8_mode(cmd):
    """The command as before the T-12 fix (the control)."""
    i = cmd.index("-X")
    assert cmd[i + 1] == "utf8"
    return cmd[:i] + cmd[i + 2:]


class TestWindowsStdio(ScanCase):
    """T-12 (GitHub's Windows runner, BUSINESS-PHASE2-12.md §6): with -E, Windows gave the detector a cp1252,
    text-mode (CRLF) stdout. A verdict with a character outside cp1252 made the detector fail (UnicodeEncodeError),
    one with a cp1252 character was not UTF-8; the wrapper took both as internal errors and, with on-error: warn, a
    FINDING passed with exit 0. Every verdict also had CRLF. Reproduced here with a non-UTF-8 locale (the code page)
    and a stdout set to CRLF before the launcher (text mode). Each test first shows that the reproduction fails
    without the fix (a control), then that the fix gives the bytes of a normal run."""

    def locale(self):
        env = non_utf8_locale()
        if env is None:
            self.skipTest("locale %s is not available here" % LOCALE)
        return env

    def tree(self, files):
        d = tempfile.mkdtemp(prefix="ic-win-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        write_tree(d, files)
        return d

    def detect(self, tree, cmd, env_extra=None):
        env = launcher.child_env(dict(os.environ, **(env_extra or {})))
        return subprocess.run(cmd, cwd=tree, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)

    def run_launcher(self, tree, env_extra, control):
        env = dict(os.environ, **env_extra)
        if not control:
            return launcher.run(VENDOR, tree, ["compose.yaml"], AT, "High", environ=env)
        real = launcher.command
        with mock.patch.object(launcher, "command", lambda *a: without_utf8_mode(real(*a))):
            return launcher.run(VENDOR, tree, ["compose.yaml"], AT, "High", environ=env)

    def test_command_runs_the_detector_in_utf8_mode(self):
        cmd = launcher.command(PY, VENDOR, ["compose.yaml"], AT, "High")
        self.assertEqual(cmd[1:7], ["-E", "-s", "-B", "-X", "utf8", "-c"])
        # LF is set right after sys.path[0] is replaced, before the detector is imported
        self.assertRegex(launcher.LAUNCHER, r"sys\.path\[0\] = v; sys\.stdout\.reconfigure\(newline=chr\(10\)\); "
                                            r"from isocheck\.cli import main;")

    def test_outside_code_page(self):
        env = self.locale()
        tree = self.tree(OUTSIDE_CODE_PAGE)
        cmd = launcher.command(PY, VENDOR, ["compose.yaml"], AT, "High")
        normal = self.detect(tree, cmd)
        self.assertEqual(normal.returncode, 1, normal.stderr)
        self.assertIn("→".encode("utf-8"), normal.stdout)
        self.assertIn("テスト".encode("utf-8"), normal.stdout)
        self.assertEqual((1, normal.stdout), reference_cli(tree, ["compose.yaml"]))     # I-1 (normal run)
        control = self.detect(tree, without_utf8_mode(cmd), env)
        self.assertEqual(control.stdout, b"", "control: the locale does not reproduce the Windows failure")
        self.assertIn(b"UnicodeEncodeError", control.stderr)
        self.assertEqual(self.run_launcher(tree, env, control=True)["kind"], "input-error")   # "internal" before A-1
        fixed = self.detect(tree, cmd, env)
        self.assertEqual((fixed.returncode, fixed.stdout), (1, normal.stdout), fixed.stderr)
        res = self.run_launcher(tree, env, control=False)
        self.assertEqual((res["kind"], res["code"], res["stdout"]), ("verdict", 1, normal.stdout))

    def test_inside_code_page(self):
        env = self.locale()
        tree = self.tree(INSIDE_CODE_PAGE)
        cmd = launcher.command(PY, VENDOR, ["compose.yaml"], AT, "High")
        normal = self.detect(tree, cmd)
        self.assertEqual(normal.returncode, 1, normal.stderr)
        self.assertIn("é".encode("utf-8"), normal.stdout)
        control = self.detect(tree, without_utf8_mode(cmd), env)
        self.assertEqual(control.returncode, 1)
        self.assertIn(b"\xe9", control.stdout)
        self.assertRaises(UnicodeDecodeError, control.stdout.decode, "utf-8")
        self.assertEqual(self.run_launcher(tree, env, control=True)["kind"], "input-error")   # "internal" before A-1
        fixed = self.detect(tree, cmd, env)
        self.assertEqual((fixed.returncode, fixed.stdout), (1, normal.stdout), fixed.stderr)
        self.assertEqual(self.run_launcher(tree, env, control=False)["kind"], "verdict")

    def test_crlf_stdout(self):
        crlf = "import sys; sys.stdout.reconfigure(newline=chr(13) + chr(10)); "
        tree = self.tree(OUTSIDE_CODE_PAGE)
        cmd = launcher.command(PY, VENDOR, ["compose.yaml"], AT, "High")
        i = cmd.index("-c") + 1
        normal = self.detect(tree, cmd)
        self.assertNotIn(b"\r", normal.stdout)
        control_launcher = launcher.LAUNCHER.replace("sys.stdout.reconfigure(newline=chr(10)); ", "")
        self.assertNotEqual(control_launcher, launcher.LAUNCHER)
        control = self.detect(tree, cmd[:i] + [crlf + control_launcher] + cmd[i + 1:])
        self.assertIn(b"\r\n", control.stdout, "control: CRLF was not reproduced")
        fixed = self.detect(tree, cmd[:i] + [crlf + launcher.LAUNCHER] + cmd[i + 1:])
        self.assertEqual((fixed.returncode, fixed.stdout), (1, normal.stdout), fixed.stderr)

    def test_gate_under_non_utf8_locale(self):
        """The T-12 symptom: a FINDING passed with exit 0 (on-error: warn). With the fix the gate fails (exit 1) and
        reports/1.json is the bytes of a normal run."""
        env = self.locale()
        normal = self.scan(OUTSIDE_CODE_PAGE)
        self.assertEqual(normal.code, 1, normal.log)
        with open(os.path.join(normal.reports, "1.json"), "rb") as fh:
            want = fh.read()
        control = Scan(OUTSIDE_CODE_PAGE)
        self.addCleanup(control.cleanup)
        control.env.update(env)
        real = launcher.command
        with mock.patch.object(launcher, "command", lambda *a: without_utf8_mode(real(*a))):
            control.run()
        # the control still loses the verdict (the T-12 cause); since the Action fix A-1 that fails the step (2)
        # instead of passing with exit 0 (the T-12 symptom)
        self.assertEqual(control.code, 2, "control: the lost verdict was not reproduced")
        self.assertIn("without a verdict", control.log)
        self.assertFalse(os.path.exists(os.path.join(control.reports, "1.json")))
        fixed = Scan(OUTSIDE_CODE_PAGE)
        self.addCleanup(fixed.cleanup)
        fixed.env.update(env)
        fixed.run()
        self.assertEqual(fixed.code, 1, fixed.log)
        self.assertNotIn("internal error", fixed.log)
        with open(os.path.join(fixed.reports, "1.json"), "rb") as fh:
            self.assertEqual(fh.read(), want)

    def wrapper_process(self, flags, env_extra):
        """`wrapper scan` as action.yml runs it (a process, run from the action directory). Returns the exit code
        and the bytes of stdout, stderr, reports/1.json, the outputs and the summary (temporary paths replaced)."""
        root = tempfile.mkdtemp(prefix="ic-win-")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        ws, rt = os.path.join(root, "ws"), os.path.join(root, "rt")
        write_tree(ws, OUTSIDE_CODE_PAGE)
        os.makedirs(rt)
        work = tempfile.mkdtemp(prefix=entry.WORK_PREFIX, dir=rt)
        env = dict({"PATH": os.environ.get("PATH", ""), "GITHUB_WORKSPACE": ws, "RUNNER_TEMP": rt,
                    "GITHUB_OUTPUT": os.path.join(root, "output.txt"),
                    "GITHUB_STEP_SUMMARY": os.path.join(root, "summary.md"), "IC_ANALYZED_AT": AT}, **env_extra)
        p = subprocess.run([PY, "-E", "-s", "-B"] + flags + ["-m", "wrapper", "scan", "--work", work, "--tier",
                                                              "free"],
                           cwd=ACTION, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)

        def read(path):
            if not os.path.exists(path):
                return None
            with open(path, "rb") as fh:
                data = fh.read()
            return re.sub(rb"ghadelimiter_[0-9a-f]+", b"D", data.replace(root.encode("utf-8"), b"ROOT"))
        return {"code": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
                "report": read(os.path.join(rt, "isocheck-out", "reports", "1.json")),
                "outputs": read(env["GITHUB_OUTPUT"]), "summary": read(env["GITHUB_STEP_SUMMARY"])}

    def test_wrapper_process_under_non_utf8_locale(self):
        """action.yml starts the wrapper with -X utf8 too: its annotations quote the customer's text. Without it
        the wrapper's own stdout fails under the code page and the step's outputs are never written."""
        env = self.locale()
        normal = self.wrapper_process(["-X", "utf8"], {})
        self.assertEqual(normal["code"], 1, normal["stderr"])
        self.assertIn("→".encode("utf-8"), normal["stdout"])
        self.assertIsNotNone(normal["outputs"])
        control = self.wrapper_process([], env)
        self.assertIn(b"UnicodeEncodeError", control["stderr"], "control: not reproduced")
        self.assertIsNone(control["outputs"])
        fixed = self.wrapper_process(["-X", "utf8"], env)
        self.assertEqual(fixed, normal)

    def test_action_yml_runs_every_python_step_in_utf8_mode(self):
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            runs = [l.strip() for l in fh if '"$IC_PY"' in l]
        self.assertEqual(len(runs), 5)
        for line in runs:
            self.assertIn('"$IC_PY" -E -s -B -X utf8 -m wrapper', line)

    def test_wrapper_stdout_is_lf(self):
        """Both entry points set the wrapper's own stdout to LF when run as a program (stdout set to CRLF first,
        as on Windows); the control calls main() of the same module without that line."""
        pre = "import sys, runpy; sys.stdout.reconfigure(newline=chr(13) + chr(10)); "
        cases = (("wrapper.vendor_check", ["vendor"], b"vendor check: OK\n"),
                 ("wrapper.__main__", ["scan", "--help"], b"usage: python -m wrapper scan"))
        for mod, argv, head in cases:
            with self.subTest(mod):
                main = pre + "sys.argv = ['x'] + %r; runpy.run_module(%r, run_name='__main__')" % (argv, mod)
                ctl = pre + "m = runpy.run_module(%r); sys.exit(m['main'](%r))" % (mod, argv)
                a = subprocess.run([PY, "-E", "-s", "-B", "-X", "utf8", "-c", main], cwd=ACTION,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                b = subprocess.run([PY, "-E", "-s", "-B", "-X", "utf8", "-c", ctl], cwd=ACTION,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(a.returncode, 0, a.stderr)
                self.assertTrue(a.stdout.startswith(head), a.stdout[:80])
                self.assertNotIn(b"\r", a.stdout)
                self.assertIn(b"\r\n", b.stdout, "control: CRLF was not reproduced")
                self.assertEqual(b.stdout.replace(b"\r\n", b"\n"), a.stdout)

    def test_wrapper_text_files_are_lf(self):
        """The wrapper's text files (licence.json and errors.json through _write_json, the step outputs and the
        summary) are LF even where text mode writes CRLF: `open` is replaced by one whose default newline is CRLF
        (Windows), and only an explicit newline="\n" escapes it. Not the licence cache record (licence.write_record):
        it is RepoGrant's code (test_t4_licence T4Copy), is only read back by json.load and is no output."""
        from wrapper import gh

        def crlf_open(*a, **kw):
            kw.setdefault("newline", "\r\n")
            return io.open(*a, **kw)
        d = tempfile.mkdtemp(prefix="ic-win-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        ctl = os.path.join(d, "control.txt")
        with mock.patch("builtins.open", crlf_open):
            with open(ctl, "w", encoding="utf-8") as fh:   # the control: no newline given
                fh.write("a\nb\n")
        with open(ctl, "rb") as fh:
            self.assertEqual(fh.read(), b"a\r\nb\r\n")
        doc = {"state": "FREE_NO_KEY", "x": [1, 2]}
        env = {"GITHUB_OUTPUT": os.path.join(d, "out.txt"), "GITHUB_STEP_SUMMARY": os.path.join(d, "sum.md")}
        with mock.patch("builtins.open", crlf_open), mock.patch.dict(os.environ, env):
            entry._write_json(d, "licence.json", doc)
            entry.record_error(d, "scan", "internal error (X)")
            gh.set_output("one", "1")
            gh.set_output("many", "1\n2")
            gh.append_summary("# s\n\nline\n")
        for name in ("licence.json", "errors.json", "out.txt", "sum.md"):
            with open(os.path.join(d, name), "rb") as fh:
                data = fh.read()
            self.assertIn(b"\n", data, name)
            self.assertNotIn(b"\r", data, name)


if __name__ == "__main__":
    unittest.main()
