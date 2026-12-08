"""T-14 tests (BUSINESS-PHASE1-DESIGN.md §2.4, §14 T-14; BUSINESS-PHASE2-14.md §4 item 4): DEVELOPMENT.md, the
maintainer's procedure, checked against the repository, so that the procedure cannot run ahead of the code or fall
behind it. Nothing is run here that the procedure runs; only what it names is checked.

  python3 -B -m unittest discover -s action/tests -p test_t14_development.py -v

  Paths      every file and folder DEVELOPMENT.md names exists (in action/, or in the development repository
             when it is present; the Action repository on its own skips the development repository's paths)
  Commands   every `-p <file> -k <Class>` in its commands names a test file and classes that exist, and every test
             class or method it names in the text exists
  Values     the dates, trees, pins, versions and endpoints it states are the bundle's, tools/pins.py's,
             action.yml's and the wrapper's
  Split      the competitor re-check (M2) is not in this public file (owner decision 2026-12-05): only a pointer
             to the development repository's MAINTENANCE.md, which holds it
"""
import ast
import datetime as _dt
import glob
import json
import os
import re
import sys
import unittest

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
DEV_REPO = os.path.dirname(ACTION)
VENDOR = os.path.join(ACTION, "vendor")
sys.path.insert(0, ACTION)
sys.path.insert(0, os.path.join(ACTION, "tools"))

import pins  # noqa: E402
from wrapper import launcher, polar  # noqa: E402

HAS_DEV_REPO = os.path.isfile(os.path.join(DEV_REPO, "bench_runner.py")) and \
    os.path.isdir(os.path.join(DEV_REPO, "isocheck"))
# Named in DEVELOPMENT.md but not expected to exist: an example of a future record's name.
NOT_YET = {"MAINTENANCE-2027-Q1.md"}
# Named as RepoGrant's files (in ../RepoScope/action/), checked only when that folder is present.
REPOGRANT = {"tests/t10_sandbox_measure.py"}
# Generic names, checked by a pattern in the development repository.
GENERIC = {"meta.json": "bench/*/*/meta.json"}
DEV_ONLY = {"tests/test_smoke.py"}   # the development repository's tests/, not action/tests/
ACTION_OWN = ("tools/", "wrapper/", "tests/", "vendor/", "action/", "action.yml")   # must exist on its own too
FILELIKE = re.compile(r"^[\w.*/-]+(\.(py|md|json|yml|txt)|/)$")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


DOC = read(os.path.join(ACTION, "DEVELOPMENT.md"))
FLAT = " ".join(DOC.split())


def ticked():
    return sorted(set(re.findall(r"`([^`\s]+)`", DOC)))


def test_classes(path):
    tree = ast.parse(read(path))
    out = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            out[node.name] = {n.name for n in node.body if isinstance(n, ast.FunctionDef)}
    return out


class Paths(unittest.TestCase):
    def resolve(self, tok):
        tok = tok.rstrip("/") or tok
        if "*" in tok:
            return [p for base in (ACTION, os.path.join(ACTION, "wrapper"), DEV_REPO)
                    for p in glob.glob(os.path.join(base, tok))]
        bases = [ACTION, DEV_REPO] + [os.path.join(ACTION, d) for d in ("wrapper", "tests", "tools", "vendor")] + \
            [os.path.join(DEV_REPO, "isocheck")]
        return [os.path.join(b, tok) for b in bases if os.path.exists(os.path.join(b, tok))]

    def test_every_named_path_exists(self):
        checked = 0
        for tok in ticked():
            if not FILELIKE.match(tok) or tok in NOT_YET or "<" in tok:
                continue
            with self.subTest(tok):
                if tok in GENERIC:
                    if HAS_DEV_REPO:
                        self.assertTrue(glob.glob(os.path.join(DEV_REPO, GENERIC[tok])), tok)
                    continue
                if tok in REPOGRANT:
                    rg = os.path.join(os.path.dirname(DEV_REPO), "RepoScope", "action", tok)
                    if os.path.isdir(os.path.dirname(os.path.dirname(rg))):
                        self.assertTrue(os.path.isfile(rg), rg)
                    continue
                if tok.startswith("../"):
                    if HAS_DEV_REPO and os.path.isdir(os.path.join(DEV_REPO, os.path.dirname(tok.rstrip("/")))):
                        self.assertTrue(os.path.exists(os.path.join(DEV_REPO, tok)), tok)
                    continue
                found = self.resolve(tok)
                if not found and not HAS_DEV_REPO and (tok in DEV_ONLY or not tok.startswith(ACTION_OWN)):
                    continue        # a development-repository path, in the Action repository on its own
                self.assertTrue(found, "%s is named in DEVELOPMENT.md but does not exist" % tok)
                checked += 1
        self.assertGreater(checked, 20)

    def test_not_yet_names_are_still_examples(self):
        for tok in NOT_YET:
            self.assertIn("for example `%s`" % tok, DOC)


class Commands(unittest.TestCase):
    def test_p_and_k_name_existing_tests(self):
        lines = [ln for ln in DOC.splitlines() if " -p " in ln and "unittest" in ln]
        self.assertGreaterEqual(len(lines), 3)
        for ln in lines:
            with self.subTest(ln.strip()[:80]):
                f = re.search(r" -p (\S+\.py)", ln).group(1)
                path = os.path.join(TESTS, f)
                self.assertTrue(os.path.isfile(path), f)
                classes = test_classes(path)
                for k in re.findall(r" -k (\w+)", ln):
                    self.assertIn(k, classes, "%s has no class %s" % (f, k))

    def test_named_test_classes_and_methods_exist(self):
        named = {
            "test_t4_licence.py": {"C6Adapter": ["test_mapping_table"], "T4Copy": []},
            "test_t9_docs.py": {"Bundle": [], "ThirdParty": [], "Snapshots": [], "ExitCodes": []},
            "test_t8_invariants.py": {"I1Modes": [], "I1Pipeline": [], "Clock": []},
        }
        for f, want in named.items():
            classes = test_classes(os.path.join(TESTS, f))
            for cls, methods in want.items():
                self.assertTrue(re.search(r"\b%s\b" % cls, DOC), "%s is not named in DEVELOPMENT.md" % cls)
                self.assertIn(cls, classes, (f, cls))
                for m in methods:
                    self.assertTrue(re.search(r"\b%s\.%s\b" % (cls, m), DOC), "%s.%s" % (cls, m))
                    self.assertIn(m, classes[cls], (f, cls, m))
        every = {}
        for path in glob.glob(os.path.join(TESTS, "test_*.py")):
            for cls, ms in test_classes(path).items():
                every.setdefault(cls, set()).update(ms)
        for cls, m in re.findall(r"\b([A-Z]\w+)\.(test_\w+)\b", DOC):
            self.assertIn(m, every.get(cls, ()), "%s.%s is named in DEVELOPMENT.md but does not exist" % (cls, m))
        for f in ("test_t4_licence.py", "test_t5_wiring.py", "test_t8_invariants.py", "test_t9_docs.py",
                  "test_vendor_identity.py"):
            self.assertTrue(os.path.isfile(os.path.join(TESTS, f)), f)

    def test_polar_fake_names(self):
        src = read(os.path.join(TESTS, "polar_fake.py"))
        self.assertIn("def granted(", src)
        self.assertIn("NOT_FOUND = {\"error\": \"ResourceNotFound\"", src)
        for name in ("`granted()`", "`NOT_FOUND`", "`behaviours`", "`scenario`"):
            self.assertIn(name, DOC)

    def test_repogrant_copy_constants(self):
        src = read(os.path.join(TESTS, "test_t4_licence.py"))
        commit = re.search(r'^RG_COMMIT = "([0-9a-f]{40})"', src, re.M).group(1)
        self.assertIn("commit `%s`" % commit[:7], DOC)
        self.assertIn("changed since %s" % commit[:7], DOC)
        self.assertIn("RepoGrant's %s changed since %s", src)
        for name in ("RG_COMMIT", "RG_SHA256"):
            self.assertIn("`%s`" % name, DOC)

    def test_tools_options(self):
        bv = read(os.path.join(ACTION, "tools", "build_vendor.py"))
        for opt in ("--commit", "--pyyaml-site", "--out"):
            self.assertIn('"%s"' % opt, bv)
        self.assertIn("cross_version.py --work <scratch>/work --out <scratch>/out", DOC)
        if HAS_DEV_REPO:
            cv = read(os.path.join(DEV_REPO, "reports", "business-phase2-8", "cross_version.py"))
            self.assertIn('"--out"', cv)
            self.assertIn('"--work"', cv)
        self.assertNotIn('"commit": None', bv)    # recorded from the public clone since the sales start; M4 step 5
        self.assertIn("def read_public_release(clone)", bv)
        self.assertIn("`public_release.commit`", DOC)
        self.assertIn("`PUBLIC_RELEASE_COMMIT`", DOC)
        self.assertNotIn("not built yet", DOC)


class Values(unittest.TestCase):
    def test_snapshot_dates(self):
        snaps = []
        for p in sorted(glob.glob(os.path.join(VENDOR, "snapshots", "*.json"))):
            s = json.loads(read(p))
            r = _dt.date.fromisoformat(s["retrieved_at"])
            snaps.append((r, s["max_age_days"], r + _dt.timedelta(days=s["max_age_days"] + 1)))
        self.assertEqual(len(snaps), pins.SNAPSHOT_FILES)
        (captured, age, stale), = set(snaps)
        last_fresh = stale - _dt.timedelta(days=1)
        self.assertIn("captured on %s with `max_age_days` %d" % (captured, age), FLAT)
        self.assertIn("fresh up to `analyzed_at` %s and **stale from %s**" % (last_fresh, stale), FLAT)
        self.assertIn("before %s" % last_fresh, FLAT)
        self.assertIn("The four snapshots", FLAT)

    def test_pins(self):
        self.assertIn("git diff --name-only %s NEW_COMMIT:isocheck" % pins.BASELINE_ISOCHECK_TREE, DOC)
        names = sorted(os.path.basename(e["path"]) for e in pins.EXCEPTIONS)
        self.assertIn("(today `%s` and `%s`)" % tuple(names), FLAT)
        self.assertIn("`ISOCHECK_FILES` %d" % pins.ISOCHECK_FILES, FLAT)
        self.assertIn("`vendor/isocheck/` (%d files), `vendor/snapshots/` (%d), `vendor/yaml/` (PyYAML %s, %d + LICENSE)"
                      % (pins.ISOCHECK_FILES, pins.SNAPSHOT_FILES, pins.PYYAML_VERSION, pins.PYYAML_FILES - 1), FLAT)
        self.assertIn("pyyaml-%s.dist-info" % pins.PYYAML_VERSION, DOC)
        for name in ("SOURCE_ISOCHECK_TREE", "EXCEPTIONS", "SNAPSHOTS_TREE", "PUBLIC_RELEASE_TAG",
                     "PUBLIC_RELEASE_COMMIT"):
            self.assertTrue(hasattr(pins, name), name)
            self.assertIn("`%s`" % name, DOC)

    def test_action_yml_pins(self):
        yml = read(os.path.join(ACTION, "action.yml"))
        sp = re.search(r"actions/setup-python@([0-9a-f]{40})\s+# (v[\d.]+)", yml)
        ca = re.search(r"actions/cache/restore@([0-9a-f]{40})\s+# (v[\d.]+)", yml)
        py = re.search(r"python-version: '([\d.]+)'", yml).group(1)
        self.assertIn("`actions/setup-python` %s (`%s`)" % (sp.group(2), sp.group(1)[:8]), FLAT)
        self.assertIn("`actions/cache` %s (`%s`)" % (ca.group(2), ca.group(1)[:8]), FLAT)
        self.assertIn("Pins `actions/setup-python` %s and `actions/cache` %s by commit SHA; Python `%s`"
                      % (sp.group(2), ca.group(2), py), FLAT)
        self.assertIn("python%s -B -W error::ResourceWarning" % py, DOC)

    def test_polar_endpoint(self):
        self.assertIn("`POST %s`" % polar.PATH, DOC)
        self.assertIn("production `%s`" % polar.PRODUCTION, DOC)
        self.assertIn("sandbox `%s`" % polar.SANDBOX, DOC)

    def test_launcher_and_manifest(self):
        self.assertIn("`SCHEMA_VERSION`", DOC)
        self.assertTrue(launcher.SCHEMA_VERSION)
        m = json.loads(read(os.path.join(VENDOR, "MANIFEST.json")))
        self.assertEqual(m["schema"], "isocheck.vendor-manifest/v1")
        self.assertIn("`%s`" % m["schema"], DOC)
        self.assertIn('["source"]["commit"]', DOC)
        self.assertIsNotNone(m["source"]["commit"])


class Split(unittest.TestCase):
    """M2 (the competitor re-check) lives in the development repository (owner decision 2026-12-05)."""

    WORDS = ("compose-lint", "devcontainerguard", "decolint", "KICS", "Checkmarx", "KT-2", "wedge", "competitor",
             "position change", "gh api search")

    def test_no_competitor_procedure_in_the_public_file(self):
        low = DOC.lower()
        for w in self.WORDS:
            self.assertNotIn(w.lower(), low, w)

    def test_pointer_to_the_development_repository(self):
        self.assertIn("### M2. Competing tools", DOC)
        self.assertIn("`MAINTENANCE.md` at its root", FLAT)

    def test_development_repository_holds_m2(self):
        path = os.path.join(DEV_REPO, "MAINTENANCE.md")
        if not HAS_DEV_REPO:
            self.skipTest("the development repository is not next to this folder")
        self.assertTrue(os.path.isfile(path), path)
        text = read(path)
        self.assertIn("### M2. Competing tools", text)
        for w in ("compose-lint", "devcontainerguard", "decolint", "KICS"):
            self.assertIn(w, text)


if __name__ == "__main__":
    unittest.main()
