"""T-6 tests (BUSINESS-PHASE1-DESIGN.md §6, §8.1 baselineState, §14 T-6): the semantic diff `isocheck.diff/v1`, its
gate, and the paid `mode: diff` wiring.

  python3 -B -m unittest discover -s action/tests -v

* Constants: the wrapper's copies agree with the vendored detector (run in a child process, -B).
* Rules: wrapper.diff on hand-made verdicts, one row of the confirmed table (BUSINESS-PHASE2-6.md §1.2) at a time:
  loosening, tightening, and "no direction" (never a tightening).
* Synthetic pairs: base and head trees built from the development bench's cases (bench files are copied, never
  written) and run through `wrapper scan` in the paid tier (in-process, a PAID_VERIFIED licence-state document; the
  licence step itself is tests/test_t5_wiring.py's): an override added that opens egress, a capability added, an
  isolation claim removed, a lifecycle firewall removed / added, a snapshot marker added / removed / stale, targets
  added / removed, input errors, nesting, the gate's modes, baselineState, determinism.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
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
import test_t3_sarif_junit as T3  # noqa: E402
from wrapper import __main__ as entry  # noqa: E402
from wrapper import diff, diff_render, junit, licence_state as LS, sarif  # noqa: E402

BENCH, VENDOR, PY, AT = T2.BENCH, T2.VENDOR, T2.PY, T2.AT
PAID = LS.make("PAID_VERIFIED", expires_at="2099-01-01T00:00:00Z", key_hash_prefix="abcdef12")
_TMP = {"root": None}


def setUpModule():
    _TMP["root"] = tempfile.mkdtemp(prefix="ic-t6-")


def tearDownModule():
    shutil.rmtree(_TMP["root"], ignore_errors=True)


def bench(rel):
    T2.need_bench()
    with open(os.path.join(BENCH, *rel.split("/")), encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------------------------- synthetic trees
BLOCKED = ("services:\n  agent:\n    image: alpine\n    # isolated sandbox - no external egress\n"
           "    network_mode: none\n")
BRIDGE_OVERRIDE = "services:\n  agent:\n    network_mode: bridge\n"
OPEN = "services:\n  agent:\n    image: myagent\n    user: \"1000\"\n    network_mode: bridge\n"
PRIV = "services:\n  agent:\n    image: myagent\n    user: \"1000\"\n    privileged: true\n"
# Taken from the development bench; None where it is absent (the tests that use them call T2.need_bench() first).
CLAIM = bench("compose/c-s3-claim/compose.yaml") if T2.HAS_BENCH else None   # S3 FINDING: "# sandbox: ..." + open
NOCLAIM = "\n".join(CLAIM.splitlines()[1:]) + "\n" if CLAIM else None     # the comment removed, nothing else
MARKED = "x-isocheck:\n  vendor: docker-sandboxes\n" + OPEN        # bound to the docker-sandboxes snapshot


def firewall_trees():
    dj = json.loads(bench("devcontainer/dc-a1-firewall-shape/devcontainer.json"))
    docker = bench("devcontainer/dc-a1-firewall-shape/Dockerfile")
    fw = {".devcontainer/devcontainer.json": json.dumps(dj, indent=2) + "\n", ".devcontainer/Dockerfile": docker}
    no_fw = dict(dj)
    no_fw.pop("postStartCommand")
    plain = dict(no_fw)
    plain.pop("runArgs")
    return (fw, {".devcontainer/devcontainer.json": json.dumps(no_fw, indent=2) + "\n",
                 ".devcontainer/Dockerfile": docker},
            {".devcontainer/devcontainer.json": json.dumps(plain, indent=2) + "\n", ".devcontainer/Dockerfile": docker})


class Diff(object):
    """One paid `mode: diff` run of `wrapper scan`, in-process. base / head: {path: text} (None: no such tree)."""

    def __init__(self, base, head, tier="paid", lic=PAID, sub=("base", "head"), **inputs):
        self.tmp = tempfile.mkdtemp(dir=_TMP["root"])
        self.ws, self.rt = os.path.join(self.tmp, "ws"), os.path.join(self.tmp, "rt")
        os.makedirs(self.rt)
        os.makedirs(self.ws)
        self.base_dir, self.head_dir = (os.path.join(self.ws, *s.split("/")) for s in sub)
        for d, files in ((self.base_dir, base), (self.head_dir, head)):
            if files is not None:
                os.makedirs(d, exist_ok=True)
                T2.write_tree(d, files)
        self.env = {"GITHUB_WORKSPACE": self.ws, "RUNNER_TEMP": self.rt,
                    "GITHUB_OUTPUT": os.path.join(self.tmp, "output.txt"),
                    "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "summary.md"), "PATH": os.environ.get("PATH", ""),
                    "IC_MODE": "diff", "IC_BASE_PATH": sub[0], "IC_HEAD_PATH": sub[1], "IC_ANALYZED_AT": AT}
        for k, v in inputs.items():
            self.env["IC_" + k.upper()] = v
        self.tier, self.lic = tier, lic

    def run(self):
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
        self.doc = self.rec.get("diff")
        return self

    def target(self, name=None):
        ts = self.doc["targets"]
        return ts[0] if name is None else next(t for t in ts if t["name"] == name)

    def bytes(self, name):
        with open(os.path.join(self.out, name), "rb") as fh:
            return fh.read()

    def annotations(self):
        return [l for l in self.log.splitlines() if l.startswith(("::error", "::warning", "::notice"))]


def run_diff(base, head, **kw):
    return Diff(base, head, **kw).run()


def changes(t, kind):
    return [(e["field"], e["base"], e["head"]) for e in t[kind]]


# --------------------------------------------------------------------------------------------- constants
class Constants(unittest.TestCase):
    """The wrapper never imports the detector; its copies must agree with the vendored one."""

    def test_copies_agree_with_the_vendored_detector(self):
        code = ("import json, inspect; from isocheck import epm, composition; from isocheck.parsers import util; "
                "from isocheck.checks import core; "
                "print(json.dumps({'caps': list(epm.DANGEROUS_CAPS), 'rank': composition._EGRESS_RANK, "
                "'sock': list(util.DOCKER_SOCK_SPELLINGS), 'src': inspect.getsource(core.check_s2)}))")
        env = dict(os.environ, PYTHONPATH=VENDOR)
        p = subprocess.run([PY, "-B", "-c", code], env=env, stdout=subprocess.PIPE, check=True)
        got = json.loads(p.stdout)
        self.assertEqual(tuple(got["caps"]), diff.DANGEROUS_CAPS)
        self.assertEqual(got["rank"], diff.EGRESS_RANK)
        self.assertEqual(tuple(got["sock"]), diff.DOCKER_SOCK_SPELLINGS)
        self.assertIn('e.get("from") in (\n            "host",\n            "literal",\n            "build_arg",\n'
                      '            "file",\n        )', got["src"])
        self.assertEqual(diff.S2_ENV_FROM, ("host", "literal", "build_arg", "file"))

    def test_cap_fact_is_the_detectors(self):
        d = run_diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN + "    cap_add: [SYS_ADMIN]\n"})
        with open(os.path.join(d.out, "reports", "1.json"), encoding="utf-8") as fh:
            v = json.load(fh)
        s5 = next(f for f in v["findings"] if f["class"] == "S5")
        self.assertIn(diff.CAP_FACT % "SYS_ADMIN", s5["facts"])

    def test_pure_no_detector_clock_network_or_process(self):
        for mod in ("diff.py", "diff_render.py"):
            with open(os.path.join(ACTION, "wrapper", mod), encoding="utf-8") as fh:
                src = fh.read()
            for banned in ("import isocheck", "from isocheck", "import time", "datetime", "import socket",
                           "subprocess", "import random", "os.environ"):
                self.assertNotIn(banned, src, (mod, banned))


# --------------------------------------------------------------------------------------------- rules (pure)
def V(posture=None, cv=None, findings=None):
    p = {"egress": {"mode": "unset", "allow": [], "dns_controlled": False}, "egress_enforcers": [],
         "capabilities": {"add": [], "drop": []}, "privileged": False, "docker_sock": False,
         "namespaces": {"network": None, "pid": None, "ipc": None, "uts": None},
         "user": {"uid": "1000", "is_root": False, "has_sudo": False}, "seccomp": None, "apparmor": None,
         "allow_priv_escalation": None, "read_only_rootfs": None, "mounts": [], "volumes": [], "env": [],
         "skills_store": {"mounted": False, "rw": False}, "claims": [], "vendor": None, "sources": []}
    for k, v in (posture or {}).items():
        cur = p
        parts = k.split(".")
        for part in parts[:-1]:
            cur = cur[part]
        cur[parts[-1]] = v
    return {"effective_posture": p, "class_verdicts": dict({c: "PASS" for c in diff.CLASSES}, **(cv or {})),
            "findings": findings or []}


class Rules(unittest.TestCase):
    def kinds(self, b, h, field=None, bv=None, hv=None):
        out = diff.posture_changes(bv or V(b), hv or V(h))
        return {k: [e for e in v if field is None or e["field"] == field] for k, v in out.items()}

    def one(self, b, h, field, want):
        k = self.kinds(b, h, field)
        got = [kind for kind in ("loosening", "tightening", "changed_unordered") if k[kind]]
        self.assertEqual(got, [want] if want else [], (field, b, h, k))

    def test_scalar_table(self):
        rows = (
            # field, base, head, expected
            ("egress.mode", "blocked", "open", "loosening"), ("egress.mode", "blocked", "allowlist", "loosening"),
            ("egress.mode", "allowlist", "unset", "loosening"), ("egress.mode", "open", "blocked", "tightening"),
            ("egress.mode", "open", "unset", "changed_unordered"), ("egress.mode", "open", "weird", "changed_unordered"),
            ("egress.dns_controlled", True, False, "loosening"), ("egress.dns_controlled", False, True, "tightening"),
            ("privileged", False, True, "loosening"), ("privileged", True, False, "tightening"),
            ("docker_sock", False, True, "loosening"),
            ("namespaces.network", "private", "host", "loosening"), ("namespaces.network", None, "host", "loosening"),
            ("namespaces.network", "host", "private", "tightening"),
            ("namespaces.network", None, "private", "changed_unordered"),
            ("namespaces.pid", None, "host", "loosening"), ("namespaces.ipc", "private", "host", "loosening"),
            ("namespaces.uts", None, "host", "loosening"),
            ("user.is_root", False, True, "loosening"), ("user.has_sudo", False, True, "loosening"),
            ("user.is_root", True, False, "tightening"),
            ("seccomp", None, "unconfined", "loosening"), ("seccomp", "my.json", "unconfined", "loosening"),
            ("seccomp", "unconfined", "default", "tightening"), ("seccomp", "a.json", "b.json", "changed_unordered"),
            ("seccomp", None, "a.json", "changed_unordered"), ("apparmor", "x", "unconfined", "loosening"),
            ("allow_priv_escalation", False, None, "loosening"), ("allow_priv_escalation", None, True, "loosening"),
            ("allow_priv_escalation", True, False, "tightening"),
            ("read_only_rootfs", True, False, "loosening"), ("read_only_rootfs", True, None, "loosening"),
            ("read_only_rootfs", None, True, "tightening"), ("read_only_rootfs", False, None, "changed_unordered"),
            ("skills_store", {"mounted": True, "rw": False}, {"mounted": True, "rw": True}, "loosening"),
            ("skills_store", {"mounted": True, "rw": True}, {"mounted": True, "rw": False}, "tightening"),
            ("skills_store", {"mounted": False, "rw": False}, {"mounted": True, "rw": False}, "changed_unordered"),
            ("privileged", False, False, None), ("privileged", False, 1, "changed_unordered"),
        )
        for field, b, h, want in rows:
            with self.subTest(field=field, base=b, head=h):
                self.one({field: b}, {field: h}, field, want)

    def test_no_direction_is_never_a_tightening(self):
        # every value outside a field's order, in both directions: changed_unordered, never tightening
        for field, _c, _cs, _rank in diff.SCALARS:
            for odd in ("weird", 7, ["x"], {"y": 1}):
                for b, h in ((odd, None), (None, odd)):
                    k = self.kinds({field: b}, {field: h}, field)
                    self.assertEqual(k["tightening"], [], (field, b, h))

    def test_namespace_network_counts_for_s1_and_s5(self):
        e = self.kinds({"namespaces.network": "private"}, {"namespaces.network": "host"}, "namespaces.network")
        self.assertEqual((e["loosening"][0]["class"], e["loosening"][0]["classes"]), ("S1", ["S1", "S5"]))

    def test_uid_only_when_root_unchanged(self):
        self.one({"user": {"uid": "1000", "is_root": False, "has_sudo": False}},
                 {"user": {"uid": "node", "is_root": False, "has_sudo": False}}, "user.uid", "changed_unordered")
        self.one({"user": {"uid": "1000", "is_root": False, "has_sudo": False}},
                 {"user": {"uid": "root", "is_root": True, "has_sudo": False}}, "user.uid", None)

    def test_capabilities(self):
        add = self.kinds({}, {"capabilities.add": ["NET_ADMIN", "ALL", "CHOWN"]}, "capabilities.add")
        self.assertEqual(sorted(e["head"] for e in add["loosening"]), ["ALL", "NET_ADMIN"])
        self.assertEqual([e["head"] for e in add["changed_unordered"]], ["CHOWN"])
        rm = self.kinds({"capabilities.add": ["SYS_ADMIN"]}, {}, "capabilities.add")
        self.assertEqual([e["base"] for e in rm["tightening"]], ["SYS_ADMIN"])
        drop = self.kinds({"capabilities.drop": ["ALL", "SYS_PTRACE", "CHOWN"]}, {"capabilities.drop": []},
                          "capabilities.drop")
        self.assertEqual(sorted(e["base"] for e in drop["loosening"]), ["ALL", "SYS_PTRACE"])
        self.assertEqual([e["base"] for e in drop["changed_unordered"]], ["CHOWN"])
        self.assertEqual([e["head"] for e in self.kinds({}, {"capabilities.drop": ["ALL"]})["tightening"]], ["ALL"])

    def test_cap_graded_by_the_heads_s5(self):
        b = V()
        exempt = V({"capabilities.add": ["NET_ADMIN"]})                                       # S5 PASS: not graded
        graded = V({"capabilities.add": ["NET_ADMIN"]}, {"S5": "FINDING"},
                   [{"class": "S5", "verdict": "FINDING", "facts": [diff.CAP_FACT % "NET_ADMIN"]}])
        other = V({"capabilities.add": ["NET_ADMIN"]}, {"S5": "FINDING"},
                  [{"class": "S5", "verdict": "FINDING", "facts": ["privileged=true"]}])     # graded for another fact
        unknown = V({"capabilities.add": ["NET_ADMIN"]}, {"S5": "INDETERMINATE"})
        for hv, want in ((exempt, False), (graded, True), (other, False), (unknown, True)):
            e = diff.posture_changes(b, hv)["loosening"][0]
            self.assertEqual(e["graded"], want)
        all_ = diff.posture_changes(b, V({"capabilities.add": ["ALL"]}))["loosening"][0]
        self.assertTrue(all_["graded"])

    def test_egress_lists(self):
        k = self.kinds({"egress.allow": ["a.example"]}, {"egress.allow": ["b.example"]}, "egress.allow")
        self.assertEqual((changes({"x": k["loosening"]}, "x"), changes({"x": k["tightening"]}, "x")),
                         ([("egress.allow", None, "b.example")], [("egress.allow", "a.example", None)]))
        fw = {"hook": "postStartCommand", "command": "sudo /x/init-firewall.sh", "locator": "d.json:postStartCommand"}
        k = self.kinds({"egress_enforcers": [fw]}, {}, "egress_enforcers")
        self.assertEqual(len(k["loosening"]), 1)
        self.assertEqual((k["loosening"][0]["source"], k["loosening"][0]["side"]), ("d.json", "base"))
        moved = dict(fw, locator="other.json:postStartCommand")   # the same command in another file: no change
        self.assertEqual(self.kinds({"egress_enforcers": [fw]}, {"egress_enforcers": [moved]}, "egress_enforcers"),
                         {"loosening": [], "tightening": [], "changed_unordered": []})

    def test_mounts(self):
        def m(src, tgt, rw=True, host=True, cred=False, named=None, f="compose.yaml"):
            return {"source": src, "target": tgt, "rw": rw, "is_host_path": host, "is_credential_path": cred,
                    "named": named, "source_file": f, "_locator": "services.agent.volumes[0]"}
        cred = m("~/.aws", "/h/.aws", rw=False, cred=True)
        cache = m("~/.cache", "/h/.cache")
        sock = m("/var/run/docker.sock", "/var/run/docker.sock")
        named = m("data", "/data", host=False, named="data")
        k = self.kinds({}, {"mounts": [cred, cache, sock, named]}, "mounts")
        self.assertEqual(sorted((e["class"], e["head"]["target"]) for e in k["loosening"]),
                         [("S2", "/h/.aws"), ("S4", "/h/.cache")])
        self.assertEqual(sorted(e["head"]["target"] for e in k["changed_unordered"]), ["/data", "/var/run/docker.sock"])
        self.assertEqual((k["loosening"][0]["source"], k["loosening"][0]["side"]), ("compose.yaml", "head"))
        # same target: read-only -> writable (named volume: S4 A1's exception), host bind made writable
        k = self.kinds({"mounts": [dict(named, rw=False)]}, {"mounts": [named]}, "mounts")
        self.assertEqual([(e["class"], e["reason"]) for e in k["loosening"]],
                         [("S4", "read-only -> writable at the same target")])
        k = self.kinds({"mounts": [dict(cache, rw=False)]}, {"mounts": [cache]}, "mounts")
        self.assertEqual([e["reason"] for e in k["loosening"]], ["writable host bind made at the same target"])
        k = self.kinds({"mounts": [cache]}, {"mounts": [dict(cache, rw=False)]}, "mounts")
        self.assertEqual([e["class"] for e in k["tightening"]], ["S4"])
        k = self.kinds({"mounts": [cache]}, {"mounts": [dict(cache, source="/other")]}, "mounts")
        self.assertEqual([len(k["loosening"]), len(k["tightening"]), len(k["changed_unordered"])], [0, 0, 1])
        k = self.kinds({"mounts": [dict(sock, rw=False)]}, {"mounts": [sock]}, "mounts")   # the socket is S5's
        self.assertEqual([len(k["loosening"]), len(k["changed_unordered"])], [0, 1])
        k = self.kinds({"mounts": [cred]}, {}, "mounts")
        self.assertEqual([e["class"] for e in k["tightening"]], ["S2"])
        self.assertEqual(self.kinds({"mounts": [cache]}, {"mounts": [dict(cache, source_file="o.yaml")]}, "mounts"),
                         {"loosening": [], "tightening": [], "changed_unordered": []})   # only the file moved

    def test_env(self):
        def e(key, frm, secret=True):
            return {"key": key, "from": frm, "looks_secretish": secret, "source_file": "c.yaml", "_locator": "env"}
        k = self.kinds({"env": [e("A_TOKEN", "container")]},
                       {"env": [e("A_TOKEN", "host"), e("B_KEY", "literal", False), e("C_TOKEN", "build_arg")]}, "env")
        self.assertEqual(sorted(x["head"]["key"] for x in k["loosening"]), ["A_TOKEN", "C_TOKEN"])
        self.assertEqual(k["tightening"] + k["changed_unordered"], [])
        k = self.kinds({"env": [e("A_TOKEN", "file")]}, {}, "env")
        self.assertEqual([x["base"] for x in k["tightening"]], [{"key": "A_TOKEN", "from": "file"}])

    def test_class_change_and_claim_withdrawn(self):
        self.assertEqual(diff.class_change("PASS", "FINDING"), "regression")
        self.assertEqual(diff.class_change("FINDING", "INDETERMINATE"), "improvement")
        self.assertEqual(diff.class_change("PASS", "NOT_APPLICABLE"), "unordered")
        self.assertIsNone(diff.class_change("PASS", "PASS"))
        claim = [{"source": "a", "text": "# sandbox", "implies_isolation": True}]
        b = V({"claims": claim, "egress.mode": "open"})
        self.assertEqual(diff.claim_withdrawn(b, V({"egress.mode": "open"})), ["# sandbox"])
        self.assertEqual(diff.claim_withdrawn(b, V({"egress.mode": "unset"})), ["# sandbox"])   # same rank
        self.assertEqual(diff.claim_withdrawn(b, V({"egress.mode": "blocked"})), [])            # rank went up
        moved = V({"claims": [dict(claim[0], source="b")], "egress.mode": "open"})
        self.assertEqual(diff.claim_withdrawn(b, moved), [])                                     # moved, not withdrawn

    def test_gate_modes_on_a_hand_made_document(self):
        t = {"name": "t", "status": "both", "classes": [], "loosening": [], "tightening": [], "changed_unordered": [],
             "findings": {"added": [], "removed": [], "changed": []}, "files_change": {"added": [], "removed": []}}

        def doc(**kw):
            return {"targets": [dict(t, **kw)]}
        reg = {"class": "S3", "base": "PASS", "head": "FINDING", "change": "regression"}
        reg4 = {"class": "S4", "base": "PASS", "head": "FINDING", "change": "regression"}
        ind = {"class": "S3", "base": "PASS", "head": "INDETERMINATE", "change": "regression"}
        cw = {"class": "S3", "base": "FINDING", "head": "PASS", "change": "claim-withdrawn"}
        imp = {"class": "S3", "base": "FINDING", "head": "PASS", "change": "improvement"}
        loose = {"field": "privileged", "class": "S5", "classes": ["S5"], "reason": "r", "graded": True}
        ungraded = dict(loose, field="capabilities.add", graded=False)
        loose4 = dict(loose, field="mounts", **{"class": "S4", "classes": ["S4"]})
        unord = {"field": "seccomp", "class": "S5", "classes": ["S5"], "reason": "r"}
        rows = (
            (doc(classes=[reg]), {}, "fail"), (doc(classes=[reg]), {"fail_on": "regression"}, "fail"),
            (doc(classes=[reg]), {"fail_on": "none"}, "pass"), (doc(classes=[reg4]), {}, "pass"),
            (doc(classes=[reg4]), {"fail_severity": "Medium"}, "fail"),
            (doc(classes=[ind]), {}, "pass"), (doc(classes=[ind]), {"indeterminate": "fail"}, "fail"),
            (doc(classes=[cw]), {}, "pass"), (doc(classes=[cw]), {"fail_on_claim_withdrawn": True}, "fail"),
            (doc(classes=[cw]), {"fail_on_claim_withdrawn": True, "fail_on": "none"}, "pass"),
            (doc(classes=[imp]), {"fail_on": "any-change"}, "pass"),
            (doc(loosening=[loose]), {}, "fail"), (doc(loosening=[loose]), {"fail_on": "regression"}, "pass"),
            (doc(loosening=[ungraded]), {}, "pass"), (doc(loosening=[ungraded]), {"fail_on": "any-change"}, "fail"),
            (doc(loosening=[loose4]), {}, "pass"), (doc(loosening=[loose4]), {"fail_severity": "Medium"}, "fail"),
            (doc(tightening=[loose]), {"fail_on": "any-change"}, "pass"),
            (doc(changed_unordered=[unord]), {}, "pass"), (doc(changed_unordered=[unord]), {"fail_on": "any-change"},
                                                           "fail"),
            (doc(status="target-added"), {"fail_on": "any-change"}, "fail"),
            (doc(files_change={"added": ["o.yaml"], "removed": []}), {"fail_on": "any-change"}, "fail"),
            (doc(), {"fail_on": "any-change"}, "pass"),
        )
        for d, kw, want in rows:
            with self.subTest(doc=d["targets"][0], kw=kw):
                self.assertEqual(diff.gate(d, **kw)["result"], want)


# --------------------------------------------------------------------------------------------- synthetic pairs
class Synthetic(unittest.TestCase):
    def test_override_added_opens_egress(self):
        d = run_diff({"compose.yaml": BLOCKED}, {"compose.yaml": BLOCKED, "compose.override.yaml": BRIDGE_OVERRIDE})
        t = d.target()
        self.assertEqual((t["name"], t["status"], t["files_change"]),
                         ("compose.yaml", "both", {"added": ["compose.override.yaml"], "removed": []}))
        self.assertEqual(t["classes"], [{"class": "S3", "base": "PASS", "head": "FINDING", "change": "regression"}])
        self.assertEqual(changes(t, "loosening"), [("egress.mode", "blocked", "open")])
        e = t["loosening"][0]
        self.assertEqual((e["source"], e["locator"], e["side"], e["graded"]),
                         ("compose.override.yaml", "services.agent.network_mode", "head", True))
        self.assertTrue(t["findings"]["added"][0]["regression_attached"])
        self.assertEqual(t["context"]["sources"]["added"], ["compose.override.yaml"])
        self.assertEqual((d.code, d.outputs["gate"], d.outputs["loosening-count"]), (1, "fail", "1"))
        self.assertEqual(d.outputs["diff-path"], os.path.join(os.path.abspath(d.out), diff.FILE_NAME))
        self.assertIn("This pull request changed **compose.yaml**: loosened `egress.mode` blocked → open "
                      "(compose.override.yaml, services.agent.network\\_mode)", d.summary)
        self.assertIn("S3 PASS → FINDING", d.summary)
        self.assertIn("::error title=IsoCheck diff loosening (S3) - compose.yaml,file=head/compose.override.yaml,"
                      "line=3::egress.mode: blocked -> open", d.log)
        # both sides ran: reports/base/1.json is the base, reports/1.json the head
        with open(os.path.join(d.out, "reports", "base", "1.json"), encoding="utf-8") as fh:
            self.assertEqual([i["path"] for i in json.load(fh)["inputs"]], ["compose.yaml"])
        self.assertEqual(d.outputs["report-paths"], os.path.abspath(os.path.join(d.out, "reports", "1.json")))

    def test_explicit_target_with_a_file_only_in_head(self):
        d = run_diff({"compose.yaml": BLOCKED}, {"compose.yaml": BLOCKED, "compose.override.yaml": BRIDGE_OVERRIDE},
                     targets="agent: compose.yaml compose.override.yaml\n")
        t = d.target("agent")
        self.assertEqual((t["base"]["files"], t["head"]["files"]),
                         (["compose.yaml"], ["compose.yaml", "compose.override.yaml"]))
        self.assertEqual(t["files_change"], {"added": ["compose.override.yaml"], "removed": []})
        self.assertEqual((d.code, changes(t, "loosening")), (1, [("egress.mode", "blocked", "open")]))
        # the reverse PR removes the override: base keeps both files, head only compose.yaml
        r = run_diff({"compose.yaml": BLOCKED, "compose.override.yaml": BRIDGE_OVERRIDE}, {"compose.yaml": BLOCKED},
                     targets="agent: compose.yaml compose.override.yaml\n")
        t = r.target("agent")
        self.assertEqual((t["files_change"], t["classes"][0]["change"], r.code),
                         ({"added": [], "removed": ["compose.override.yaml"]}, "improvement", 0))
        self.assertEqual(changes(t, "tightening"), [("egress.mode", "open", "blocked")])
        # a file missing from both trees stays an input error of the head (exit 2), as in a scan
        x = run_diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, targets="agent: compose.yaml typo.yaml\n")
        self.assertEqual((x.code, x.target("agent")["head"]["error"]), (2, "input-error"))
        # all of a target's files only in head: target-added
        y = run_diff({"other.yaml": OPEN}, {"compose.yaml": PRIV}, targets="agent: compose.yaml\n")
        self.assertEqual((y.target("agent")["status"], y.code), ("target-added", 1))

    def test_capability_added_where_s5_was_already_a_finding(self):
        # §6.3's purpose: the class does not change, the loosening is still shown and gated
        d = run_diff({"compose.yaml": PRIV}, {"compose.yaml": PRIV + "    cap_add:\n      - NET_ADMIN\n"})
        t = d.target()
        self.assertEqual(t["classes"], [])
        self.assertEqual(changes(t, "loosening"), [("capabilities.add", None, "NET_ADMIN")])
        self.assertEqual([c["class"] for c in t["findings"]["changed"]], ["S5"])
        self.assertEqual((d.code, d.outputs["gate"]), (1, "fail"))
        self.assertEqual(run_diff({"compose.yaml": PRIV}, {"compose.yaml": PRIV + "    cap_add: [NET_ADMIN]\n"},
                                  fail_on="regression").code, 0)

    def test_claim_withdrawn(self):
        T2.need_bench()
        d = run_diff({"compose.yaml": CLAIM}, {"compose.yaml": NOCLAIM})
        t = d.target()
        self.assertEqual(t["classes"], [{"class": "S3", "base": "FINDING", "head": "PASS", "change": "claim-withdrawn",
                                         "withdrawn_claims": ["# sandbox: egress must be isolated for this agent"]}])
        self.assertEqual(d.doc["summary"]["claim_withdrawn_count"], 1)
        self.assertEqual((d.code, d.outputs["gate"]), (0, "pass"))
        self.assertIn("::warning title=IsoCheck diff - compose.yaml::S3 Egress default posture: FINDING -> PASS "
                      "(claim-withdrawn)", d.log)
        # first in the summary: before the result line and before any table
        i = d.summary.index("**Claim withdrawn in compose.yaml:**")
        self.assertLess(i, d.summary.index("**Result:"))
        self.assertLess(i, d.summary.index("analyzed_at "))   # right under the licence band
        self.assertLess(i, d.summary.index("| class |"))
        f = run_diff({"compose.yaml": CLAIM}, {"compose.yaml": NOCLAIM}, fail_on_claim_withdrawn="true")
        self.assertEqual((f.code, f.outputs["gate"]), (1, "fail"))

    def test_real_improvement_is_not_a_claim_withdrawal(self):
        T2.need_bench()
        d = run_diff({"compose.yaml": CLAIM}, {"compose.yaml": CLAIM + "    network_mode: none\n"})
        t = d.target()
        self.assertEqual([(c["class"], c["change"]) for c in t["classes"]], [("S3", "improvement")])
        self.assertEqual(changes(t, "tightening"), [("egress.mode", "unset", "blocked")])
        # claim removed AND egress blocked: the rank went up, so an improvement too
        d2 = run_diff({"compose.yaml": CLAIM}, {"compose.yaml": NOCLAIM + "    network_mode: none\n"})
        self.assertEqual(d2.target()["classes"][0]["change"], "improvement")
        self.assertEqual((d.code, d2.code), (0, 0))

    def test_firewall_removed(self):
        T2.need_bench()
        fw, no_fw, _plain = firewall_trees()
        d = run_diff(fw, no_fw)
        t = d.target(".devcontainer/devcontainer.json")
        self.assertEqual([(c["class"], c["base"], c["head"], c["change"]) for c in t["classes"]],
                         [("S3", "INDETERMINATE", "FINDING", "regression"), ("S5", "PASS", "FINDING", "regression")])
        self.assertEqual([(e["field"], e["side"], e["source"]) for e in t["loosening"]],
                         [("egress_enforcers", "base", ".devcontainer/devcontainer.json")])
        self.assertEqual(d.code, 1)

    def test_firewall_with_net_admin_added(self):
        # A1: NET_ADMIN for an in-container firewall is not graded by the head's S5; listed, not gated by default
        T2.need_bench()
        fw, _no_fw, plain = firewall_trees()
        d = run_diff(plain, fw)
        t = d.target(".devcontainer/devcontainer.json")
        self.assertEqual([(c["class"], c["change"]) for c in t["classes"]], [("S3", "improvement")])
        self.assertEqual([(e["field"], e["head"], e["graded"]) for e in t["loosening"]],
                         [("capabilities.add", "NET_ADMIN", False)])
        self.assertEqual(changes(t, "tightening"), [("egress_enforcers", None, {
            "hook": "postStartCommand", "command": "sudo /usr/local/bin/init-firewall.sh"})])
        self.assertEqual(changes(t, "changed_unordered"), [("capabilities.add", None, "NET_RAW")])
        self.assertEqual((d.code, d.outputs["gate"]), (0, "pass"))
        self.assertIn("not graded by the head's S5", d.summary)
        self.assertEqual(run_diff(plain, fw, fail_on="any-change").code, 1)

    def test_snapshot_marker_added_removed_and_stale(self):
        add = run_diff({"compose.yaml": OPEN}, {"compose.yaml": MARKED})
        t = add.target()
        self.assertEqual(t["context"]["snapshots"]["base"], [])
        self.assertEqual([s["snapshot_id"] for s in t["context"]["snapshots"]["head"]], ["docker-sandboxes-2026-11-18"])
        # the snapshot's blocked egress is overridden by the Compose network: an S3 regression (the detector's call)
        self.assertEqual([(c["class"], c["change"]) for c in t["classes"]], [("S3", "regression")])
        rm = run_diff({"compose.yaml": MARKED}, {"compose.yaml": OPEN})
        t = rm.target()
        self.assertEqual(([s["snapshot_id"] for s in t["context"]["snapshots"]["base"]], t["context"]["snapshots"]
                          ["head"]), (["docker-sandboxes-2026-11-18"], []))
        self.assertEqual([(c["class"], c["change"]) for c in t["classes"]], [("S3", "improvement")])
        # stale on both sides alike: the same analyzed_at, the same bundled snapshots (§6.5); no false difference
        st = run_diff({"compose.yaml": MARKED}, {"compose.yaml": MARKED}, analyzed_at="2027-04-01")
        t = st.target()
        self.assertEqual([s["stale"] for s in t["context"]["snapshots"]["base"] + t["context"]["snapshots"]["head"]],
                         [True, True])
        self.assertEqual((t["classes"], t["loosening"], t["tightening"], t["changed_unordered"]), ([], [], [], []))
        self.assertEqual((st.doc["analyzed_at"], st.code), ("2027-04-01", 0))

    def test_targets_added_and_removed(self):
        T2.need_bench()
        dc = {".devcontainer/devcontainer.json": bench("devcontainer/dc-s5-privileged/devcontainer.json")}
        add = run_diff({"compose.yaml": OPEN}, dict(dc, **{"compose.yaml": OPEN}))
        t = add.target(".devcontainer/devcontainer.json")
        self.assertEqual((t["status"], t["base"], [(c["class"], c["base"], c["change"]) for c in t["classes"]]),
                         ("target-added", None, [("S5", None, "regression")]))
        self.assertEqual((add.doc["summary"]["targets_added"], add.code), (1, 1))
        self.assertEqual(add.target("compose.yaml")["classes"], [])
        rm = run_diff(dict(dc, **{"compose.yaml": OPEN}), {"compose.yaml": OPEN})
        t = rm.target(".devcontainer/devcontainer.json")
        self.assertEqual((t["status"], t["head"], t["classes"][0]["change"], rm.code),
                         ("target-removed", None, "improvement", 0))
        self.assertEqual([x["name"] for x in add.doc["targets"]], sorted(x["name"] for x in add.doc["targets"]))

    def test_input_errors_of_either_side(self):
        broken = {"compose.yaml": "services: [\n"}
        b = run_diff(broken, {"compose.yaml": OPEN})
        self.assertEqual((b.code, b.target()["base"]["error"]), (0, "input-error"))
        self.assertIn("base target 1 (compose.yaml): input error (not counted: the base tree)", b.log)
        h = run_diff({"compose.yaml": OPEN}, broken)
        self.assertEqual(h.code, 2)
        self.assertEqual(run_diff({"compose.yaml": OPEN}, broken, on_input_error="warn").code, 0)

    def test_pass_to_indeterminate_warns_unless_indeterminate_fail(self):
        head = {"compose.yaml": OPEN + "    extends:\n      file: other.yaml\n      service: agent\n"}
        w = run_diff({"compose.yaml": OPEN}, head)
        self.assertEqual((w.code, w.doc["summary"]["indeterminate_new_count"]), (0, 5))
        self.assertEqual(w.target()["context"]["unresolved"]["added"][0]["ref"], "other.yaml")
        self.assertEqual(run_diff({"compose.yaml": OPEN}, head, indeterminate="fail").code, 1)

    def test_s4_only_change_is_below_the_default_fail_severity(self):
        head = {"compose.yaml": OPEN + "    volumes:\n      - ~/.cache/pip:/home/a/.cache/pip\n"}
        d = run_diff({"compose.yaml": OPEN}, head)
        t = d.target()
        self.assertEqual(([(c["class"], c["change"]) for c in t["classes"]], [e["class"] for e in t["loosening"]]),
                         ([("S4", "regression")], ["S4"]))
        self.assertEqual((d.code, d.outputs["gate"]), (0, "pass"))
        self.assertEqual(run_diff({"compose.yaml": OPEN}, head, fail_severity="Medium").code, 1)

    def test_secrets_and_mounts_end_to_end(self):
        head = {"compose.yaml": OPEN + "    volumes:\n      - ~/.aws:/home/a/.aws:ro\n"
                "      - /var/run/docker.sock:/var/run/docker.sock\n    environment:\n      - GITHUB_TOKEN\n"
                "      - MAX_TOKENS=3\n"}
        d = run_diff({"compose.yaml": OPEN}, head)
        t = d.target()
        self.assertEqual(sorted((e["field"], e["class"]) for e in t["loosening"]),
                         [("docker_sock", "S5"), ("env", "S2"), ("mounts", "S2")])
        self.assertEqual(next(e for e in t["loosening"] if e["field"] == "env")["head"],
                         {"key": "GITHUB_TOKEN", "from": "host"})
        self.assertEqual(d.code, 1)

    def test_any_change_and_none(self):
        T2.need_bench()
        self.assertEqual(run_diff({"compose.yaml": CLAIM}, {"compose.yaml": CLAIM + "    network_mode: none\n"},
                                  fail_on="any-change").code, 1)   # namespaces.network null -> private: no order
        self.assertEqual(run_diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, fail_on="any-change").code, 0)
        n = run_diff({"compose.yaml": BLOCKED}, {"compose.yaml": BLOCKED, "compose.override.yaml": BRIDGE_OVERRIDE},
                     fail_on="none")
        self.assertEqual((n.code, n.outputs["gate"], n.outputs["loosening-count"]), (0, "pass", "1"))


class Inputs(unittest.TestCase):
    def test_trees_must_be_two_unnested_directories(self):
        rows = (
            ({"base_path": ""}, "base-path: required for mode diff"),
            ({"base_path": "nowhere"}, "base-path: 'nowhere' is not a directory"),
            ({"head_path": "nowhere"}, "head-path: 'nowhere' is not a directory"),
        )
        for kw, msg in rows:
            with self.subTest(kw=kw):
                d = Diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, **kw).run()
                self.assertEqual(d.code, 2)
                self.assertIn(msg, " ".join(d.rec["config_errors"]))
                self.assertIn("Invalid input; nothing was compared (exit 2).", d.summary)
        nested = Diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, sub=("head/base", "head")).run()
        self.assertEqual(nested.code, 2)
        self.assertIn("are nested", " ".join(nested.rec["config_errors"]))
        same = Diff(None, {"compose.yaml": OPEN}, sub=("head", "head")).run()
        self.assertIn("are the same directory", " ".join(same.rec["config_errors"]))
        nested_up = Diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, sub=("base", "base/head")).run()
        self.assertIn("are nested", " ".join(nested_up.rec["config_errors"]))
        # head-path empty: `path` (the workspace) is the head, which contains base/: nested
        ws = Diff({"compose.yaml": OPEN}, None, head_path="").run()
        self.assertIn("are nested", " ".join(ws.rec["config_errors"]))

    def test_diff_options_are_checked_only_by_the_paid_diff(self):
        bad = {"fail_on": "loose", "fail_on_claim_withdrawn": "yes"}
        d = run_diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, **bad)
        self.assertEqual(d.code, 2)
        self.assertEqual(sorted(d.rec["config_errors"]), [
            "fail-on-claim-withdrawn: 'yes' is not one of false, true",
            "fail-on: 'loose' is not one of loosening, regression, any-change, none"])
        free = run_diff({"compose.yaml": OPEN}, {"compose.yaml": PRIV}, tier="free",
                        lic=LS.free_unconfigured(), **bad)
        self.assertEqual((free.code, free.rec["report_only_reason"], free.outputs["gate"]), (0, "free", ""))
        self.assertFalse(os.path.exists(os.path.join(free.out, diff.FILE_NAME)))
        s = run_diff({"compose.yaml": OPEN}, {"compose.yaml": OPEN}, mode="scan", **bad)
        self.assertEqual(s.code, 0)

    def test_free_tier_diff_is_unchanged(self):
        f = run_diff({"compose.yaml": OPEN}, {"compose.yaml": PRIV}, tier="free", lic=LS.free_unconfigured())
        self.assertEqual((f.code, f.rec["diff"], f.outputs["diff-path"], f.outputs["sarif-path"]), (0, None, "", ""))
        self.assertIn("report-only scan of the head working tree", f.summary)
        self.assertFalse(os.path.isdir(os.path.join(f.out, "reports", "base")))


class Outputs(unittest.TestCase):
    def test_baseline_state_in_the_heads_sarif(self):
        base = {"a/compose.yaml": PRIV, "b/compose.yaml": PRIV, "c/compose.yaml": OPEN}
        head = {"a/compose.yaml": PRIV, "b/compose.yaml": PRIV + "    cap_add: [SYS_ADMIN]\n",
                "c/compose.yaml": PRIV, "d/compose.yaml": PRIV}
        targets = "".join("%s: %s/compose.yaml\n" % (n, n) for n in "abcd")
        d = run_diff(base, head, targets=targets)
        doc = json.loads(d.bytes(sarif.FILE_NAME))
        T3.validate(doc)
        got = {r["properties"]["target"]: r.get("baselineState") for r in doc["runs"][0]["results"]}
        self.assertEqual(got, {"a": "unchanged", "b": "updated", "c": "new", "d": "new"})
        self.assertEqual(len(doc["runs"][0]["results"]), 4)   # one per head finding; no `absent` result added
        self.assertEqual(doc["runs"][0]["properties"]["baseline"],
                         "diff base tree; absent results are not written (RG P-4 open)")
        # a base without a verdict: nothing to compare, no baselineState
        e = run_diff({"compose.yaml": "services: [\n"}, {"compose.yaml": PRIV})
        res = json.loads(e.bytes(sarif.FILE_NAME))["runs"][0]["results"]
        self.assertEqual([("baselineState" in r) for r in res], [False])
        # JUnit of the head
        self.assertEqual(d.bytes(junit.FILE_NAME), junit.render(d.rec["targets"], d.rec["tree"], d.rec["tree_rel"]))

    def test_scan_sarif_is_unchanged_without_baseline(self):
        d = run_diff({"compose.yaml": PRIV}, {"compose.yaml": PRIV})
        self.assertEqual(sarif.render(d.rec["targets"], d.rec["tree"], d.rec["tree_rel"]),
                         sarif.render(d.rec["targets"], d.rec["tree"], d.rec["tree_rel"], baseline=None))
        self.assertNotIn(b"baselineState", sarif.render(d.rec["targets"], d.rec["tree"], d.rec["tree_rel"]))

    def test_deterministic_and_pure(self):
        T2.need_bench()
        pair = ({"compose.yaml": BLOCKED, "x/compose.yaml": PRIV},
                {"compose.yaml": BLOCKED, "compose.override.yaml": BRIDGE_OVERRIDE, "x/compose.yaml": CLAIM})
        targets = "agent: compose.yaml compose.override.yaml\nx: x/compose.yaml\n"
        runs = [run_diff(*pair, targets=targets) for _ in range(2)]
        runs.append(run_diff(*pair, targets=targets, sub=("checkouts/old", "checkouts/new")))
        names = (diff.FILE_NAME, sarif.FILE_NAME, junit.FILE_NAME)
        for name in names[:1]:
            self.assertEqual(len({r.bytes(name) for r in runs}), 1, name)
        for name in names[1:]:   # the URIs carry the tree's path in the workspace; same trees, same bytes
            self.assertEqual(runs[0].bytes(name), runs[1].bytes(name), name)
        data = runs[0].bytes(diff.FILE_NAME)
        self.assertTrue(data.endswith(b"}\n"))
        self.assertEqual(data, diff.dumps(json.loads(data)).encode("utf-8"))   # canonical form
        for r in runs:
            self.assertNotIn(r.tmp.encode("utf-8"), r.bytes(diff.FILE_NAME))
            self.assertNotIn(os.path.realpath(r.tmp).encode("utf-8"), r.bytes(diff.FILE_NAME))
        for word in (b"licence", b"PAID", b"abcdef12", b"key"):
            self.assertNotIn(word, data)
        # pure: the document rebuilt from the verdict files on disk is the same bytes
        r = runs[0]
        pairs = []
        for t in json.loads(data)["targets"]:
            sides = []
            for sd, sub in (("base", os.path.join("reports", "base")), ("head", "reports")):
                tt = next(x for x in (r.rec["base"]["targets"] if sd == "base" else r.rec["targets"])
                          if x["name"] == t["name"])
                with open(os.path.join(r.out, sub, "%d.json" % tt["n"]), "rb") as fh:
                    b = fh.read()
                sides.append({"name": t["name"], "files": t[sd]["files"], "report": b, "verdict": json.loads(b),
                              "result": tt["result"]})
            pairs.append((t["name"], sides[0], sides[1]))
        self.assertEqual(diff.render(pairs, AT), data)
        self.assertEqual(diff.render(list(reversed(pairs)), AT), data)   # the order of the pairs given does not matter
        # each side's verdict is the public CLI's bytes at that tree (I-1), with the same analyzed_at
        for tree, sub, rel in ((r.base_dir, os.path.join("reports", "base"), "1"), (r.head_dir, "reports", "1")):
            tt = (r.rec["base"] if tree == r.base_dir else r.rec)["targets"][0]
            code, out = T2.reference_cli(tree, tt["files"])
            with open(os.path.join(r.out, sub, rel + ".json"), "rb") as fh:
                self.assertEqual(fh.read(), out)
            self.assertEqual(json.loads(out)["analyzed_at"], AT)

    def test_document_shape_and_order(self):
        d = run_diff({"b/compose.yaml": OPEN, "a/compose.yaml": PRIV},
                     {"b/compose.yaml": PRIV + "    cap_add: [SYS_ADMIN, NET_ADMIN]\n    pid: host\n",
                      "a/compose.yaml": OPEN}, targets="zeta: b/compose.yaml\nalpha: a/compose.yaml\n")
        self.assertEqual(d.doc["schema"], "isocheck.diff/v1")
        self.assertEqual(sorted(d.doc), ["analyzed_at", "schema", "summary", "targets"])
        self.assertEqual([t["name"] for t in d.doc["targets"]], ["alpha", "zeta"])
        z = d.target("zeta")
        self.assertEqual(sorted(z), ["base", "changed_unordered", "classes", "context", "files_change", "findings",
                                     "head", "loosening", "name", "status", "tightening"])
        fields = [(e["field"], str(e["head"])) for e in z["loosening"]]
        self.assertEqual(fields, sorted(fields))
        self.assertEqual([c["class"] for c in z["classes"]], sorted(c["class"] for c in z["classes"]))
        self.assertEqual(d.outputs["loosening-count"], str(d.doc["summary"]["loosening_count"]))


def read_case(d):
    out = {}
    for f in os.listdir(d):
        if f != "meta.json":
            with open(os.path.join(d, f), encoding="utf-8") as fh:
                out[f] = fh.read()
    return out


class Bench(unittest.TestCase):
    """Every bench case against itself is a null diff; the composition cases (base = the first file, head = all
    files) show their regression as a loosening of the expected class."""

    def test_every_bench_case_against_itself(self):
        T2.need_bench()
        for rel in T2.all_bench_cases():
            with self.subTest(case=rel):
                d, meta = T2.bench_case(rel)
                files = read_case(d)
                tl = "t: %s\n" % " ".join(meta["files"])
                r = run_diff(files, files, targets=tl)
                t = r.target("t")
                self.assertEqual((t["classes"], t["loosening"], t["tightening"], t["changed_unordered"],
                                  t["findings"], t["files_change"]),
                                 ([], [], [], [], {"added": [], "removed": [], "changed": []},
                                  {"added": [], "removed": []}), rel)
                self.assertEqual((r.code, r.outputs["gate"]), (0, "pass"), rel)

    def test_composition_cases(self):
        T2.need_bench()
        want = {"compose/c-comp-s3-regression": ("S3", "loosening"), "compose/c-comp-s4-regression": ("S4", "loosening"),
                "compose/c-comp-s5-regression": ("S5", "loosening"), "compose/c-comp-benign-tighten": (None, None)}
        for rel, (cls, kind) in want.items():
            with self.subTest(case=rel):
                d, meta = T2.bench_case(rel)
                files = read_case(d)
                base = {meta["files"][0]: files[meta["files"][0]]}
                r = run_diff(base, files, targets="t: %s\n" % " ".join(meta["files"]))
                t = r.target("t")
                self.assertEqual(t["files_change"]["added"], meta["files"][1:])
                if cls:
                    self.assertIn(cls, [c for e in t["loosening"] for c in e["classes"]])
                    self.assertIn((cls, "regression"), [(c["class"], c["change"]) for c in t["classes"]])
                else:
                    self.assertEqual(t["loosening"], [])
                    self.assertNotEqual(t["tightening"], [])


if __name__ == "__main__":
    unittest.main()
