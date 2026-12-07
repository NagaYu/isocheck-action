"""T-3: SARIF 2.1.0 and JUnit XML as pure conversions of verdict JSON (BUSINESS-PHASE1-DESIGN.md §8; T-3).

    python3 -B -m unittest discover -s action/tests -v      (from the development repository root)

The SARIF documents are validated against the OASIS SARIF 2.1.0 schema in tests/fixtures (unmodified; copyright
notice and Notices in tests/fixtures/NOTICE-OASIS-SARIF.txt) with tests/schema_check.py (standard library; copied
unchanged from RepoGrant's action/tests at 6cf522f2), and additionally with the `jsonschema` package
(Draft4Validator) when the running interpreter has it.

Neither renderer is wired into `scan` (T-5); these tests call them directly on verdicts the detector produced
through the T-2 launcher and on verdicts that the T-2 `scan` wrote to out-dir/reports/<n>.json.
"""
import ast
import hashlib
import inspect
import json
import os
import shutil
import sys
import tempfile
import unittest
from xml.etree import ElementTree as ET

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
sys.path.insert(0, os.path.dirname(TESTS))

import schema_check  # noqa: E402
import test_t2_scan as T2  # noqa: E402
from wrapper import junit, launcher, render, sarif  # noqa: E402

SCHEMA = os.path.join(TESTS, "fixtures", "sarif-schema-2.1.0.json")
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
PUBLIC_README = os.path.join(os.path.dirname(T2.DEV_REPO), "isocheck-public", "README.md")
PUBLIC_README_BLOB = "e39f5cfb2d038ed885652c9e78688b6e3a7b93a7"   # NagaYu/isocheck d9c675e (v1.1.0) README.md
AT = T2.AT

try:
    import jsonschema  # test tooling only
except ImportError:   # pragma: no cover - depends on the interpreter
    jsonschema = None

_V = []


def validator():
    if not _V:
        with open(SCHEMA, encoding="utf-8") as fh:
            _V.append(schema_check.Validator(json.load(fh)))
    return _V[0]


def validate(doc):
    validator().validate(doc)
    if jsonschema is not None:
        with open(SCHEMA, encoding="utf-8") as fh:
            jsonschema.Draft4Validator(json.load(fh)).validate(doc)


def detect(tree, files, sev="High", at=AT):
    r = launcher.run(T2.VENDOR, tree, files, at, sev)
    assert r["kind"] == "verdict", r
    return r["verdict"]


def bench_target(rel, sev="High", at=AT, name=None):
    d, meta = T2.bench_case(rel)
    return d, {"name": name or rel, "files": list(meta["files"]), "verdict": detect(d, meta["files"], sev, at)}


def verdict(findings, class_verdicts, fail_severity="High", class_notes=None, files=("compose.yaml",)):
    """A synthetic verdict document (the detector's shape) for outcome tables the bench does not cover."""
    return {"analyzed_at": AT, "class_notes": class_notes or {}, "class_verdicts": class_verdicts,
            "effective_posture": {"sources": []}, "exit_code": 0, "fail_severity": fail_severity,
            "findings": findings, "inputs": [{"format": "compose", "path": f, "sha256": "0" * 64} for f in files],
            "isocheck_version": "1.1.0", "overall": "FINDING", "schema_version": "1", "snapshots_used": [],
            "unresolved_references": []}


def F(cls, v, sev, facts=("a fact",), note=None, prov=None):
    f = {"class": cls, "verdict": v, "severity": sev, "facts": list(facts), "provenance": prov or {}}
    if note:
        f["note"] = note
    return f


ALL_PASS = {c: "PASS" for c in render.CLASSES}


def mixed_verdict(fail_severity="High"):
    cv = dict(ALL_PASS, S2="NOT_APPLICABLE", S3="FINDING", S4="FINDING", S5="INDETERMINATE")
    return verdict([F("S3", "FINDING", "High", ["egress.mode=open"]),
                    F("S4", "FINDING", "Medium", ["home bind"]),
                    F("S5", "INDETERMINATE", "Critical", ["x"], note="downgraded to INDETERMINATE: stale")],
                   cv, fail_severity, class_notes={"S1": "a PASS note"})


# ================================================================================================== SARIF (§8.1)
class TestSarif(unittest.TestCase):
    def test_fixture_is_the_oasis_schema_with_its_notice(self):
        with open(SCHEMA, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), SCHEMA_SHA256)
        with open(os.path.join(TESTS, "fixtures", "NOTICE-OASIS-SARIF.txt"), encoding="utf-8") as fh:
            notice = fh.read()
        self.assertIn("Copyright © OASIS Open 2023. All Rights Reserved.", notice)
        self.assertIn(SCHEMA_SHA256, notice)
        self.assertIn("Notices", notice)

    def test_validator_rejects_broken_documents(self):
        T2.need_bench()
        _d, t = bench_target("compose/c-comp-s3-regression")
        good = sarif.build([t], _d)
        validate(good)
        broken = []
        b = json.loads(json.dumps(good)); b["version"] = "2.0"; broken.append(b)
        b = json.loads(json.dumps(good)); b["runs"][0]["results"][0]["level"] = "fatal"; broken.append(b)
        b = json.loads(json.dumps(good)); b["runs"][0]["results"][0]["message"] = {}; broken.append(b)
        b = json.loads(json.dumps(good)); b["runs"][0]["tool"]["driver"].pop("name"); broken.append(b)
        b = json.loads(json.dumps(good)); b["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "region"]["startLine"] = 0; broken.append(b)
        b = json.loads(json.dumps(good)); b["runs"][0]["bogus"] = 1; broken.append(b)
        for x in broken:
            with self.assertRaises(schema_check.Invalid):
                validator().validate(x)

    def test_schema_valid_on_every_bench_case_and_all_together(self):
        T2.need_bench()
        targets, n_results = [], 0
        for rel in T2.all_bench_cases():
            d, t = bench_target(rel)
            doc = sarif.build([t], d)
            validate(doc)
            n = sum(1 for f in t["verdict"]["findings"] if f["verdict"] in ("FINDING", "INDETERMINATE"))
            self.assertEqual(len(doc["runs"][0]["results"]), n, rel)
            n_results += n
            targets.append(t)
        self.assertEqual(len(targets), 48)
        doc = sarif.build(targets)            # no tree: lines fall back to 1; still valid
        validate(doc)
        self.assertEqual(len(doc["runs"][0]["results"]), n_results)
        fps = [r["partialFingerprints"][sarif.FINGERPRINT_KEY] for r in doc["runs"][0]["results"]]
        self.assertEqual(len(set(fps)), len(fps))

    def test_rules_one_per_class_from_detector_and_published_readme(self):
        rules = sarif.rules()
        self.assertEqual([r["id"] for r in rules], ["IC-S1", "IC-S2", "IC-S3", "IC-S4", "IC-S5"])
        with open(os.path.join(T2.VENDOR, "isocheck", "severity.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        consts = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
                  if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in ("CLASS_SEVERITY", "CLASS_TITLE")}
        self.assertEqual(consts["CLASS_SEVERITY"], sarif.CLASS_SEVERITY)
        for r in rules:
            c = r["properties"]["isocheck_class"]
            self.assertEqual(r["shortDescription"]["text"], "%s: %s" % (c, consts["CLASS_TITLE"][c]))
            self.assertEqual(r["defaultConfiguration"]["level"],
                             {"Critical": "error", "High": "error", "Medium": "warning"}[consts["CLASS_SEVERITY"][c]])
            self.assertLessEqual(len(r["fullDescription"]["text"]), 1024)
        if not os.path.isfile(PUBLIC_README):
            self.skipTest("public README clone not present")
        with open(PUBLIC_README, "rb") as fh:
            data = fh.read()
        self.assertEqual(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest(), PUBLIC_README_BLOB)
        import re
        rows = re.findall(r"^\| \*\*(S\d)\*\* \| (.+?) \| (\w+) \|$", data.decode("utf-8"), re.M)
        self.assertEqual([r[0] for r in rows], list(render.CLASSES))
        for c, what, sev in rows:
            self.assertEqual(sarif.RULE_FULL[c], what.replace("`", ""))
            self.assertEqual(sarif.CLASS_SEVERITY[c], sev)

    def test_results_and_levels(self):
        t = {"name": "t", "files": ["compose.yaml"], "verdict": mixed_verdict()}
        res = sarif.build([t])["runs"][0]["results"]
        self.assertEqual([(r["ruleId"], r["ruleIndex"], r["level"], r["properties"]["verdict"]) for r in res],
                         [("IC-S3", 2, "error", "FINDING"), ("IC-S4", 3, "warning", "FINDING"),
                          ("IC-S5", 4, "note", "INDETERMINATE")])
        # the full severity table, including Critical and Low
        for sev, lvl in (("Critical", "error"), ("High", "error"), ("Medium", "warning"), ("Low", "note")):
            self.assertEqual(sarif.level(F("S5", "FINDING", sev)), lvl)
            self.assertEqual(sarif.level(F("S5", "INDETERMINATE", sev)), "note")
        self.assertTrue(res[2]["message"]["text"].startswith("t: S5 INDETERMINATE (Critical) - Privileged defaults"))
        self.assertIn("note: downgraded to INDETERMINATE: stale", res[2]["message"]["text"])

    def test_level_is_not_a_gate_setting(self):
        # T-6 added `baseline` (the diff's base verdicts, for baselineState); still no gate setting
        T2.need_bench()
        self.assertEqual(list(inspect.signature(sarif.build).parameters), ["targets", "tree", "tree_rel", "baseline"])
        for rel in ("compose/c-s4-homebind", "compose/c-s5-cap", "devcontainer/dc-a1-firewall-shape"):
            levels = set()
            for sev in ("Critical", "High", "Medium", "Low"):
                d, t = bench_target(rel, sev=sev, name="x")
                levels.add(tuple(r["level"] for r in sarif.build([t], d)["runs"][0]["results"]))
            self.assertEqual(len(levels), 1, rel)

    def test_location_and_related_isolated_by(self):
        T2.need_bench()
        d, t = bench_target("compose/c-comp-s3-regression", name="stack")
        r = sarif.build([t], d)["runs"][0]["results"][0]
        pl = r["locations"][0]["physicalLocation"]
        self.assertEqual((pl["artifactLocation"]["uri"], pl["region"]["startLine"]), ("compose.override.yaml", 3))
        self.assertEqual(r["properties"]["location_method"], "locator-key-search")
        self.assertEqual(r["properties"]["composition_regression"],
                         {"field": "egress", "isolated_by": "compose.yaml", "weakened_by": "compose.override.yaml"})
        rl = r["relatedLocations"]
        self.assertEqual(len(rl), 1)
        self.assertEqual((rl[0]["physicalLocation"]["artifactLocation"]["uri"],
                          rl[0]["physicalLocation"]["region"]["startLine"]), ("compose.yaml", 6))   # network_mode: none
        self.assertEqual(rl[0]["properties"], {"role": "isolated_by", "location_method": "locator-key-search"})
        # workspace prefix (the `path` input), URI quoting, and the no-tree fallback
        doc = sarif.build([t], d, "sub dir/x")
        self.assertEqual(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "sub%20dir/x/compose.override.yaml")
        r0 = sarif.build([t])["runs"][0]["results"][0]
        self.assertEqual(r0["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertEqual(r0["properties"]["location_method"], "fallback-line-1")
        self.assertNotIn("region", r0["relatedLocations"][0]["physicalLocation"])
        self.assertEqual(r0["relatedLocations"][0]["properties"]["location_method"], "file-only")

    def test_every_composition_regression_has_related_location(self):
        T2.need_bench()
        for rel in T2.all_bench_cases():
            d, t = bench_target(rel)
            for r in sarif.build([t], d)["runs"][0]["results"]:
                cr = r["properties"].get("composition_regression")
                if cr:
                    self.assertEqual(r["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                                     cr["isolated_by"], rel)
                else:
                    self.assertNotIn("relatedLocations", r, rel)

    def test_location_methods_on_bench_are_recorded(self):
        T2.need_bench()
        seen = {}
        for rel in T2.all_bench_cases():
            d, t = bench_target(rel)
            for r in sarif.build([t], d)["runs"][0]["results"]:
                seen.setdefault(r["properties"]["location_method"], []).append(rel)
        self.assertLessEqual(set(seen), {"locator-key-search", "locator-line", "fallback-line-1",
                                         "fallback-target-file"})
        self.assertIn("locator-key-search", seen)

    def test_partial_fingerprint(self):
        f = F("S3", "FINDING", "High", ["b", "a", "a"])
        want = hashlib.sha256(json.dumps(["stack", "S3", ["a", "b"]], separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(sarif.fingerprint("stack", f), want)
        self.assertEqual(sarif.fingerprint("stack", F("S3", "FINDING", "High", ["a", "b"])), want)   # a set
        self.assertNotEqual(sarif.fingerprint("other", f), want)
        self.assertNotEqual(sarif.fingerprint("stack", F("S5", "FINDING", "High", ["a", "b"])), want)
        self.assertNotEqual(sarif.fingerprint("stack", F("S3", "FINDING", "High", ["a", "c"])), want)
        t = {"name": "stack", "files": ["compose.yaml"], "verdict": verdict([f], dict(ALL_PASS, S3="FINDING"))}
        self.assertEqual(sarif.build([t])["runs"][0]["results"][0]["partialFingerprints"],
                         {"isocheckFinding/v1": want})

    def test_no_baseline_state_and_no_verdict_targets(self):
        T2.need_bench()
        _d, t = bench_target("compose/c-comp-s3-regression")
        bad = {"name": "broken", "files": ["nope.yaml"], "verdict": None, "result": {"kind": "input-error"}}
        doc = sarif.build([t, bad])
        validate(doc)
        self.assertNotIn("baselineState", json.dumps(doc))
        self.assertEqual([x["verdict"] for x in doc["runs"][0]["properties"]["targets"]], [True, False])


# ================================================================================================== JUnit (§8.2)
class TestJUnit(unittest.TestCase):
    def cases(self, xml):
        root = ET.fromstring(xml)
        return root, {(s.get("name"), c.get("name")): c for s in root for c in s.findall("testcase")}

    def test_outcome_table(self):
        t = {"name": "t", "files": ["compose.yaml"], "verdict": mixed_verdict()}
        root, cs = self.cases(junit.build([t]))
        s = root.find("testsuite")
        self.assertEqual([c.get("name") for c in s.findall("testcase")],
                         ["S1 Metadata-endpoint reachability", "S2 Env-secret leakage into the session",
                          "S3 Egress default posture", "S4 Inter-session persistence", "S5 Privileged defaults"])
        c = {k[1][:2]: v for k, v in cs.items()}
        # PASS with a class note: passes, note in system-out
        self.assertEqual([x.tag for x in c["S1"]], ["system-out"])
        self.assertEqual(c["S1"].find("system-out").text, "note: a PASS note")
        # NOT_APPLICABLE: skipped with a reason
        self.assertEqual([x.tag for x in c["S2"]], ["skipped"])
        self.assertTrue(c["S2"].find("skipped").get("message").startswith("NOT_APPLICABLE: "))
        # FINDING >= fail-severity: failure
        self.assertEqual([x.tag for x in c["S3"]], ["failure"])
        self.assertEqual(c["S3"].find("failure").get("type"), "IC-S3")
        self.assertIn("fact: egress.mode=open", c["S3"].find("failure").text)
        # FINDING < fail-severity: passes, text in system-out
        self.assertEqual([x.tag for x in c["S4"]], ["system-out"])
        self.assertIn("FINDING below fail-severity High", c["S4"].find("system-out").text)
        # INDETERMINATE: skipped with the reason (the note)
        self.assertEqual([x.tag for x in c["S5"]], ["skipped", "system-out"])
        self.assertEqual(c["S5"].find("skipped").get("message"), "INDETERMINATE: downgraded to INDETERMINATE: stale")
        self.assertEqual((s.get("tests"), s.get("failures"), s.get("errors"), s.get("skipped")), ("5", "1", "0", "2"))
        # a note that already says INDETERMINATE is not prefixed twice
        v2 = verdict([F("S3", "INDETERMINATE", "High", note="INDETERMINATE: lifecycle firewall")],
                     dict(ALL_PASS, S3="INDETERMINATE"))
        _r, cs2 = self.cases(junit.build([{"name": "u", "files": ["c.yaml"], "verdict": v2}]))
        self.assertEqual(cs2[("u", "S3 Egress default posture")].find("skipped").get("message"),
                         "INDETERMINATE: lifecycle firewall")
        self.assertEqual((root.get("tests"), root.get("failures"), root.get("errors"), root.get("skipped")),
                         ("5", "1", "0", "2"))

    def test_fail_severity_comes_from_the_verdict(self):
        T2.need_bench()
        t = {"name": "t", "files": ["compose.yaml"], "verdict": mixed_verdict("Medium")}
        _root, cs = self.cases(junit.build([t]))
        c = {k[1][:2]: v for k, v in cs.items()}
        self.assertEqual([x.tag for x in c["S4"]], ["failure"])
        # and on a real run: the detector's --fail-severity reaches the verdict and so the JUnit outcome
        d, t = bench_target("compose/c-s4-homebind", sev="Medium")
        _r, cs = self.cases(junit.build([t], d))
        self.assertEqual([x.tag for x in cs[(t["name"], "S4 Inter-session persistence")]], ["failure"])
        d, t = bench_target("compose/c-s4-homebind", sev="High")
        _r, cs = self.cases(junit.build([t], d))
        self.assertEqual([x.tag for x in cs[(t["name"], "S4 Inter-session persistence")]], ["system-out"])

    def test_unknown_verdict_and_target_without_verdict_are_errors(self):
        t = {"name": "t", "files": ["a.yaml"], "verdict": verdict([], dict(ALL_PASS, S1="NOT_DETERMINABLE"))}
        bad = {"name": "b", "files": ["b.yaml"], "verdict": None,
               "result": {"kind": "input-error", "message": "isocheck: cannot read b.yaml"}}
        root, cs = self.cases(junit.build([t, bad]))
        self.assertEqual(cs[("t", "S1 Metadata-endpoint reachability")][0].tag, "error")
        e = cs[("b", "verdict")].find("error")
        self.assertEqual((e.get("message"), e.text), ("no verdict: input-error", "isocheck: cannot read b.yaml"))
        self.assertEqual((root.get("tests"), root.get("errors")), ("6", "2"))

    def test_every_bench_case_parses_and_counts_add_up(self):
        T2.need_bench()
        targets = []
        for rel in T2.all_bench_cases():
            d, t = bench_target(rel)
            root, cs = self.cases(junit.build([t], d))
            v = t["verdict"]
            cv = v["class_verdicts"]
            want_fail = sum(1 for f in v["findings"] if f["verdict"] == "FINDING"
                            and render.SEVERITY_RANK[f["severity"]] >= render.SEVERITY_RANK[v["fail_severity"]])
            want_skip = sum(1 for c in cv.values() if c in ("INDETERMINATE", "NOT_APPLICABLE"))
            self.assertEqual((root.get("tests"), root.get("failures"), root.get("skipped"), root.get("errors")),
                             ("5", str(want_fail), str(want_skip), "0"), rel)
            # a failing suite iff the detector's exit code is 1
            self.assertEqual(want_fail > 0, v["exit_code"] == 1, rel)
            targets.append(t)
        root, _cs = self.cases(junit.build(targets))
        self.assertEqual(len(root.findall("testsuite")), 48)
        self.assertEqual(root.get("tests"), str(48 * 5))

    def test_xml_cannot_be_broken_by_text_from_files(self):
        f = F("S3", "FINDING", "High", ['claim: "</failure><x>&\x01\x1b"', "]]>"])
        t = {"name": 'n"<&>\x00', "files": ["c.yaml"], "verdict": verdict([f], dict(ALL_PASS, S3="FINDING"))}
        xml = junit.build([t])
        root, _cs = self.cases(xml)          # parses
        fail = root.find("testsuite/testcase/failure")
        self.assertIn('claim: "</failure><x>&��"', fail.text)
        self.assertEqual(root.find("testsuite").get("name"), 'n"<&>�')


# ================================================================================================== determinism
class TestDeterminism(unittest.TestCase):
    def test_same_verdict_same_bytes_wherever_the_tree_is(self):
        """Same verdict JSON (and judged files) -> same bytes: twice, and from two copies of the tree at different
        absolute paths. No time, no absolute path."""
        T2.need_bench()
        tmp = tempfile.mkdtemp(prefix="ic-t3-")
        self.addCleanup(shutil.rmtree, tmp, True)
        for rel in T2.all_bench_cases():
            d, meta = T2.bench_case(rel)
            outs = []
            for i in (1, 2):
                copy = os.path.join(tmp, "copy%d-%s" % (i, rel.replace("/", "_")), "deeper" * i)
                shutil.copytree(d, copy)
                t = {"name": rel, "files": list(meta["files"]), "verdict": detect(copy, meta["files"])}
                outs.append((sarif.render([t], copy), sarif.render([t], copy), junit.render([t], copy),
                             junit.render([t], copy)))
                for b in outs[-1]:
                    self.assertNotIn(tmp.encode(), b)
                    self.assertNotIn(b"Time", b)
                    self.assertNotIn(b"timestamp", b)
                    self.assertNotIn(b"hostname", b)
            self.assertEqual(outs[0][0], outs[0][1], rel)
            self.assertEqual(outs[0][2], outs[0][3], rel)
            self.assertEqual(outs[0], outs[1], rel)

    def test_real_t2_reports_convert_identically(self):
        """The T-2 `scan` (free) on every bench case writes reports/<n>.json; converting those files' bytes gives
        the same SARIF / JUnit as converting the run record's verdicts, twice over and for a second scan."""
        T2.need_bench()
        for rel in T2.all_bench_cases():
            d, meta = T2.bench_case(rel)
            files = {}   # the whole case directory (a devcontainer's referenced Dockerfile is not in meta["files"])
            for f in sorted(os.listdir(d)):
                if f != "meta.json" and os.path.isfile(os.path.join(d, f)):
                    with open(os.path.join(d, f), encoding="utf-8", newline="") as fh:
                        files[f] = fh.read()
            got = []
            for _i in (1, 2):
                s = T2.Scan(files, targets="case: " + " ".join(meta["files"])).run()
                self.addCleanup(s.cleanup)
                self.assertEqual(len(s.record["targets"]), 1, rel)
                rec = s.record["targets"][0]
                with open(os.path.join(s.reports, "1.json"), "rb") as fh:
                    from_file = json.loads(fh.read())
                self.assertEqual(from_file, rec["verdict"], rel)
                self.assertEqual(from_file, detect(d, meta["files"]), rel)   # = the bench case as it is
                t = {"name": rec["name"], "files": rec["files"], "verdict": from_file}
                sb = sarif.render([t], s.tree, s.record["tree_rel"])
                jb = junit.render([t], s.tree, s.record["tree_rel"])
                self.assertEqual(sb, sarif.render(s.record["targets"], s.tree, s.record["tree_rel"]), rel)
                self.assertEqual(jb, junit.render(s.record["targets"], s.tree, s.record["tree_rel"]), rel)
                validate(json.loads(sb))
                got.append((sb, jb))
            self.assertEqual(got[0], got[1], rel)


class TestBoundaries(unittest.TestCase):
    @staticmethod
    def imports(name):
        with open(os.path.join(os.path.dirname(TESTS), "wrapper", name), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        mods = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        mods |= {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
        return mods

    def test_wired_only_through_the_entry(self):
        # T-5 wired SARIF / JUnit into the paid scan through the entry point (__main__._write_paid) only; no other
        # wrapper module of the scan imports them (tests/test_t5_wiring.py checks when they are written)
        self.assertTrue({"sarif", "junit"} <= self.imports("__main__.py"))
        for name in ("render.py", "launcher.py", "selection.py", "exitcode.py", "gh.py", "location.py"):
            self.assertFalse(self.imports(name) & {"sarif", "junit"}, name)

    def test_pure_no_detector_clock_network_or_process(self):
        for name in ("sarif.py", "junit.py"):
            mods = self.imports(name)
            self.assertFalse({m for m in mods if "isocheck" in m}, name)
            self.assertFalse(mods & {"os", "time", "datetime", "socket", "subprocess", "urllib.request",
                                     "platform", "getpass"}, name)


if __name__ == "__main__":
    unittest.main()
