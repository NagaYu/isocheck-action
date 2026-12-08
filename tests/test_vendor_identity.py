"""T-1 tests (BUSINESS-PHASE1-DESIGN.md §2.4, §3.5): the skeleton's layout, the vendored copies, and the two identity
checks of §3.5, including the cases where they must fail (one changed byte, a missing or extra file, a planted .pyc,
a consistently edited MANIFEST).

  python3 -B -m unittest discover -s action/tests -v

Tamper cases work on a temporary copy of vendor/; the real vendor/ is never written. Nothing here imports the
vendored code (no __pycache__ may appear under vendor/). Tests that need the development repository, the public
clone or the PyYAML 6.0.3 wheel skip with a reason when one is missing.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
DEV_REPO = os.path.dirname(ACTION)
TOOLS_ROOT = os.path.dirname(DEV_REPO)
VENDOR = os.path.join(ACTION, "vendor")
PUBLIC_CLONE = os.path.join(TOOLS_ROOT, "isocheck-public")
sys.path.insert(0, os.path.join(ACTION, "tools"))
sys.path.insert(0, ACTION)
import gitobj  # noqa: E402
import pins  # noqa: E402
import verify_source  # noqa: E402
from wrapper import vendor_check  # noqa: E402


def _git_ok():
    return subprocess.run(["git", "-C", DEV_REPO, "rev-parse", "--verify", pins.BASELINE_COMMIT + "^{commit}"],
                          capture_output=True).returncode == 0


def _pyyaml_site():
    try:
        import yaml  # noqa: F401  (the installed one, never vendor/yaml: vendor/ is not on sys.path)
    except ImportError:
        return None
    site = os.path.dirname(os.path.dirname(os.path.abspath(sys.modules["yaml"].__file__)))
    return site if os.path.isdir(os.path.join(site, "pyyaml-%s.dist-info" % pins.PYYAML_VERSION)) else None


def _manifest(vendor=VENDOR):
    with open(os.path.join(vendor, "MANIFEST.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _flip_byte(path, offset=None):
    with open(path, "rb") as fh:
        data = bytearray(fh.read())
    i = len(data) // 2 if offset is None else offset
    data[i] ^= 0x01
    with open(path, "wb") as fh:
        fh.write(bytes(data))


def _rewrite_manifest_entry(vendor, rel):
    """Make MANIFEST "files" agree with the (tampered) bytes of rel, so that check 1 passes and only check 2 can
    catch the change."""
    m = _manifest(vendor)
    with open(os.path.join(vendor, *rel.split("/")), "rb") as fh:
        data = fh.read()
    for f in m["files"]:
        if f["path"] == rel:
            f.update(git_blob=gitobj.blob_sha1(data), sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
    with open(os.path.join(vendor, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=2, sort_keys=True)


class VendorCopy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ic-t1-")
        self.vendor = os.path.join(self.tmp, "vendor")
        shutil.copytree(VENDOR, self.vendor)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def path(self, rel):
        return os.path.join(self.vendor, *rel.split("/"))


class TestLayout(unittest.TestCase):
    def test_skeleton_files(self):
        for rel in ("action.yml", "wrapper/__init__.py", "wrapper/vendor_check.py", "tools/build_vendor.py",
                    "tools/verify_source.py", "vendor/MANIFEST.json", "vendor/LICENSE"):
            self.assertTrue(os.path.isfile(os.path.join(ACTION, rel)), rel)

    def test_action_yml_declares_composite_and_inputs(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed for the test interpreter")
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        self.assertEqual(doc["runs"]["using"], "composite")
        self.assertEqual(set(doc["inputs"]), {
            "mode", "licence-key", "path", "targets", "fail-severity", "indeterminate", "analyzed-at", "out-dir",
            "base-path", "head-path", "repos", "repos-file", "max-repos", "fail-on", "fail-on-claim-withdrawn",
            "fail-on-claim-added", "on-licence-loss", "on-input-error", "on-error"})
        self.assertEqual(doc["inputs"]["mode"]["default"], "scan")
        self.assertEqual(doc["inputs"]["fail-severity"]["default"], "High")
        self.assertEqual(doc["inputs"]["indeterminate"]["default"], "warn")
        self.assertEqual(doc["inputs"]["max-repos"]["default"], "100")
        self.assertEqual(set(doc["outputs"]), {
            "licence-state", "exit-code", "report-paths", "analyzed-at", "finding-count", "indeterminate-count",
            "sarif-path", "junit-path", "diff-path", "org-path", "loosening-count", "gate"})
        steps = doc["runs"]["steps"]
        self.assertEqual(steps[0]["with"]["python-version"], "3.12")
        self.assertRegex(steps[0]["uses"], r"^actions/setup-python@[0-9a-f]{40}$")
        self.assertIn("-m wrapper.vendor_check vendor", steps[1]["run"])
        self.assertIn("-B", steps[1]["run"])

    def test_vendor_contents(self):
        m = _manifest()
        paths = [f["path"] for f in m["files"]]
        self.assertEqual(paths, sorted(paths))
        groups = {"isocheck/": 0, "snapshots/": 0, "yaml/": 0}
        for p in paths:
            for g in groups:
                if p.startswith(g):
                    groups[g] += 1
        self.assertEqual(groups, {"isocheck/": 18, "snapshots/": 4, "yaml/": 18})
        self.assertIn("LICENSE", paths)
        self.assertEqual(len(paths), 18 + 4 + 18 + 1)
        # pure-Python PyYAML only: no C extension, no _yaml shim
        self.assertFalse([p for p in paths if p.endswith((".so", ".pyd", ".c")) or p.startswith("_yaml")])
        self.assertTrue(all(p.endswith(".py") or p == "yaml/LICENSE" for p in paths if p.startswith("yaml/")))
        self.assertEqual(m["schema"], "isocheck.vendor-manifest/v1")
        self.assertEqual(m["third_party"][0]["version"], "6.0.3")

    def test_no_pycache_under_vendor(self):
        for dirpath, dirnames, filenames in os.walk(VENDOR):
            self.assertNotIn("__pycache__", dirnames, dirpath)
            self.assertFalse([n for n in filenames if n.endswith((".pyc", ".pyo"))], dirpath)

    def test_manifest_is_canonical_json(self):
        with open(os.path.join(VENDOR, "MANIFEST.json"), "rb") as fh:
            raw = fh.read()
        m = json.loads(raw)
        again = (json.dumps(m, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        self.assertEqual(raw, again)


class TestCheck1(VendorCopy):
    """§3.5 check 1: every vendored file's sha256 (and size, git blob) matches MANIFEST "files"."""

    def test_real_vendor_passes(self):
        self.assertEqual(vendor_check.check(VENDOR), [])

    def test_every_listed_file_hash(self):
        # independent recomputation, not through vendor_check
        for f in _manifest()["files"]:
            with open(os.path.join(VENDOR, *f["path"].split("/")), "rb") as fh:
                data = fh.read()
            self.assertEqual(hashlib.sha256(data).hexdigest(), f["sha256"], f["path"])
            self.assertEqual(gitobj.blob_sha1(data), f["git_blob"], f["path"])
            self.assertEqual(len(data), f["bytes"], f["path"])

    def test_one_byte_changed_fails(self):
        for rel in ("isocheck/epm.py", "isocheck/engine.py", "isocheck/parsers/compose.py",
                    "snapshots/e2b-2026-11-18.json", "yaml/scanner.py", "yaml/LICENSE", "LICENSE"):
            with self.subTest(rel=rel):
                shutil.rmtree(self.vendor)
                shutil.copytree(VENDOR, self.vendor)
                self.assertEqual(vendor_check.check(self.vendor), [])
                _flip_byte(self.path(rel))
                errors = vendor_check.check(self.vendor)
                self.assertIn("sha256 differs: %s" % rel, errors)
                self.assertIn("git blob differs: %s" % rel, errors)

    def test_first_and_last_byte(self):
        for offset in (0, -1):
            with self.subTest(offset=offset):
                shutil.rmtree(self.vendor)
                shutil.copytree(VENDOR, self.vendor)
                _flip_byte(self.path("isocheck/version.py"), offset)
                self.assertIn("sha256 differs: isocheck/version.py", vendor_check.check(self.vendor))

    def test_appended_byte_fails(self):
        with open(self.path("isocheck/cli.py"), "ab") as fh:
            fh.write(b"\n")
        errors = vendor_check.check(self.vendor)
        self.assertTrue(any(e.startswith("size differs: isocheck/cli.py") for e in errors), errors)

    def test_missing_file_fails(self):
        os.remove(self.path("snapshots/modal-2026-11-18.json"))
        self.assertIn("missing (or not a regular file): snapshots/modal-2026-11-18.json",
                      vendor_check.check(self.vendor))

    def test_extra_file_fails(self):
        with open(self.path("isocheck/extra.py"), "w") as fh:
            fh.write("")
        self.assertIn("not in MANIFEST: isocheck/extra.py", vendor_check.check(self.vendor))

    def test_planted_pyc_fails(self):
        os.makedirs(self.path("isocheck/__pycache__"))
        with open(self.path("isocheck/__pycache__/epm.cpython-312.pyc"), "wb") as fh:
            fh.write(b"\0")
        self.assertIn("not in MANIFEST: isocheck/__pycache__/epm.cpython-312.pyc", vendor_check.check(self.vendor))

    def test_symlink_fails(self):
        target = self.path("isocheck/cli.py")
        os.remove(target)
        os.symlink(os.path.join(VENDOR, "isocheck", "cli.py"), target)
        self.assertIn("missing (or not a regular file): isocheck/cli.py", vendor_check.check(self.vendor))

    def test_manifest_edited_fails(self):
        m = _manifest(self.vendor)
        m["files"][0]["sha256"] = "0" * 64
        with open(self.path("MANIFEST.json"), "w", encoding="utf-8") as fh:
            json.dump(m, fh)
        self.assertIn("sha256 differs: %s" % m["files"][0]["path"], vendor_check.check(self.vendor))

    def test_manifest_bad_path_and_schema(self):
        m = _manifest(self.vendor)
        m["files"].append(dict(m["files"][0], path="../outside.py"))
        with open(self.path("MANIFEST.json"), "w", encoding="utf-8") as fh:
            json.dump(m, fh)
        self.assertIn("MANIFEST has a bad path: '../outside.py'", vendor_check.check(self.vendor))
        m["schema"] = "other/v1"
        with open(self.path("MANIFEST.json"), "w", encoding="utf-8") as fh:
            json.dump(m, fh)
        self.assertEqual(vendor_check.check(self.vendor), ["MANIFEST schema is not isocheck.vendor-manifest/v1"])

    def test_cli_exit_codes(self):
        def run(vendor):
            return subprocess.run([sys.executable, "-E", "-s", "-B", "-X", "utf8", "-m", "wrapper.vendor_check",
                                   vendor],
                                  cwd=ACTION, capture_output=True, text=True)
        ok = run(VENDOR)
        self.assertEqual((ok.returncode, ok.stdout), (0, "vendor check: OK\n"))
        _flip_byte(self.path("isocheck/epm.py"))
        bad = run(self.vendor)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("::error title=IsoCheck vendor check::sha256 differs: isocheck/epm.py", bad.stdout)
        self.assertIn("the detector is not run", bad.stdout)


@unittest.skipUnless(_git_ok(), "development repository with the baseline commit not available")
class TestCheck2(VendorCopy):
    """§3.5 check 2 (development repository): vendor/isocheck/ is the exception commit's tree, differs from the
    baseline fab9cce5 in exactly E-1 and E-2 with the recorded blobs; snapshots and LICENSE as recorded."""

    def test_real_vendor_passes(self):
        self.assertEqual(verify_source.verify(VENDOR, DEV_REPO, PUBLIC_CLONE), [])

    def test_tree_algorithm_matches_git(self):
        out = subprocess.run(["git", "-C", DEV_REPO, "ls-tree", "-r", pins.BASELINE_ISOCHECK_TREE],
                             capture_output=True, text=True, check=True).stdout
        blobs = {line.split("\t")[1]: line.split()[2] for line in out.splitlines()}
        self.assertEqual(gitobj.tree_sha1(blobs), pins.BASELINE_ISOCHECK_TREE)

    def test_baseline_difference_is_exactly_e1_e2(self):
        # restated without verify_source: git's own diff between the baseline tree and the vendored tree
        m = _manifest()
        iso = {f["path"][len("isocheck/"):]: f["git_blob"] for f in m["files"] if f["path"].startswith("isocheck/")}
        self.assertEqual(gitobj.tree_sha1(iso), m["source"]["isocheck_tree"])
        out = subprocess.run(["git", "-C", DEV_REPO, "ls-tree", "-r", m["baseline"]["isocheck_tree"]],
                             capture_output=True, text=True, check=True).stdout
        base = {line.split("\t")[1]: line.split()[2] for line in out.splitlines()}
        self.assertEqual(set(base), set(iso))
        changed = {"isocheck/" + p: (base[p], iso[p]) for p in iso if base[p] != iso[p]}
        self.assertEqual(changed, {e["path"]: (e["baseline_blob"], e["blob"]) for e in m["exceptions"]})
        self.assertEqual(sorted(changed), ["isocheck/epm.py", "isocheck/version.py"])
        if m["source"]["commit"]:
            names = subprocess.run(["git", "-C", DEV_REPO, "diff", "--name-only", m["baseline"]["isocheck_tree"],
                                    m["source"]["commit"] + ":isocheck"], capture_output=True, text=True,
                                   check=True).stdout.split()
            self.assertEqual(names, ["epm.py", "version.py"])

    def test_one_byte_in_exception_file_fails(self):
        _flip_byte(self.path("isocheck/epm.py"))
        _rewrite_manifest_entry(self.vendor, "isocheck/epm.py")
        self.assertEqual(vendor_check.check(self.vendor), [])   # check 1 alone cannot see it now
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertTrue(any("recomputes to tree" in e for e in errors), errors)
        self.assertTrue(any(e.startswith("E-1: vendored blob") for e in errors), errors)

    def test_one_byte_in_other_file_fails(self):
        _flip_byte(self.path("isocheck/engine.py"))
        _rewrite_manifest_entry(self.vendor, "isocheck/engine.py")
        self.assertEqual(vendor_check.check(self.vendor), [])
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertIn("files differing from the baseline: ['isocheck/engine.py', 'isocheck/epm.py', "
                      "'isocheck/version.py'] (expected exactly ['isocheck/epm.py', 'isocheck/version.py'])", errors)

    def test_exception_reverted_to_baseline_fails(self):
        base = subprocess.run(["git", "-C", DEV_REPO, "cat-file", "blob", pins.EXCEPTIONS[1]["baseline_blob"]],
                              capture_output=True, check=True).stdout
        with open(self.path("isocheck/version.py"), "wb") as fh:
            fh.write(base)
        _rewrite_manifest_entry(self.vendor, "isocheck/version.py")
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertIn("files differing from the baseline: ['isocheck/epm.py'] (expected exactly "
                      "['isocheck/epm.py', 'isocheck/version.py'])", errors)

    def test_added_or_removed_detector_file_fails(self):
        with open(self.path("isocheck/extra.py"), "w") as fh:
            fh.write("")
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertIn("against the baseline: added ['extra.py'], removed []", errors)
        os.remove(self.path("isocheck/extra.py"))
        os.remove(self.path("isocheck/severity.py"))
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertIn("against the baseline: added [], removed ['severity.py']", errors)

    def test_one_byte_in_snapshot_fails(self):
        _flip_byte(self.path("snapshots/daytona-2026-11-18.json"))
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertTrue(any(e.startswith("snapshots: vendored tree") for e in errors), errors)

    def test_one_byte_in_license_fails(self):
        _flip_byte(self.path("LICENSE"))
        errors = verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE)
        self.assertTrue(any(e.startswith("vendor/LICENSE blob") for e in errors), errors)

    def test_manifest_records_edited_fail(self):
        edits = {
            "baseline": lambda m: m["baseline"].update(isocheck_tree="0" * 40),
            "exception blob": lambda m: m["exceptions"][0].update(blob="0" * 40),
            "exception dropped": lambda m: m["exceptions"].pop(),
            "source tree": lambda m: m["source"].update(isocheck_tree="0" * 40),
            "public release tree": lambda m: m["public_release"].update(commit="0" * 40, isocheck_tree="1" * 40),
            "public release commit": lambda m: m["public_release"].update(commit="0" * 40),
            "public release emptied": lambda m: m["public_release"].update(commit=None, isocheck_tree=None),
        }
        for name, edit in edits.items():
            with self.subTest(edit=name):
                shutil.rmtree(self.vendor)
                shutil.copytree(VENDOR, self.vendor)
                m = _manifest(self.vendor)
                edit(m)
                with open(self.path("MANIFEST.json"), "w", encoding="utf-8") as fh:
                    json.dump(m, fh)
                self.assertNotEqual(verify_source.verify(self.vendor, DEV_REPO, PUBLIC_CLONE), [])

    def test_cli_exit_codes(self):
        def run(vendor):
            return subprocess.run([sys.executable, "-I", "-B", os.path.join(ACTION, "tools", "verify_source.py"),
                                   "--vendor", vendor, "--dev-repo", DEV_REPO], capture_output=True, text=True)
        self.assertEqual(run(VENDOR).returncode, 0)
        _flip_byte(self.path("isocheck/version.py"))
        bad = run(self.vendor)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("source identity: FAIL", bad.stdout)


@unittest.skipUnless(_git_ok() and os.path.isdir(PUBLIC_CLONE) and _pyyaml_site(),
                     "needs the development repository, ../isocheck-public and the PyYAML 6.0.3 wheel")
class TestGenerator(unittest.TestCase):
    """MANIFEST.json is generated, not hand-written: a rebuild reproduces vendor/ byte for byte."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ic-t1-build-")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def build(self, *extra):
        out = os.path.join(self.tmp, "vendor")
        m = _manifest()
        src = ["--commit", m["source"]["commit"]] if m["source"]["commit"] else ["--worktree"]
        res = subprocess.run([sys.executable, "-I", "-B", os.path.join(ACTION, "tools", "build_vendor.py")] + src +
                             ["--pyyaml-site", _pyyaml_site(), "--out", out] + list(extra),
                             capture_output=True, text=True)
        return res, out

    def test_rebuild_is_byte_identical(self):
        res, out = self.build()
        self.assertEqual(res.returncode, 0, res.stderr)

        def snapshot(root):
            got = {}
            for dirpath, _, filenames in os.walk(root):
                for n in filenames:
                    full = os.path.join(dirpath, n)
                    with open(full, "rb") as fh:
                        got[os.path.relpath(full, root)] = fh.read()
            return got
        self.assertEqual(snapshot(out), snapshot(VENDOR))

    def test_refuses_a_different_commit(self):
        res, out = self.build()
        self.assertEqual(res.returncode, 0, res.stderr)
        before = _manifest(out)
        res = subprocess.run([sys.executable, "-I", "-B", os.path.join(ACTION, "tools", "build_vendor.py"),
                              "--commit", pins.BASELINE_COMMIT, "--pyyaml-site", _pyyaml_site(), "--out", out],
                             capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertIn("isocheck/ is tree %s, expected %s" % (pins.BASELINE_ISOCHECK_TREE, pins.SOURCE_ISOCHECK_TREE),
                      res.stderr)
        self.assertEqual(_manifest(out), before)   # --out untouched on refusal


if __name__ == "__main__":
    unittest.main()
