"""T-9 tests (BUSINESS-PHASE1-DESIGN.md §10, §11, §13, §14 T-9): the customer-facing drafts (README.md, EULA.md,
LICENSE-PAID-TERMS.md, SNAPSHOTS.md, THIRD_PARTY.md) checked against action.yml, the wrapper, the bundle and runs of
the Action, so that the documents cannot run ahead of the implementation or fall behind it (the same idea as
RepoGrant's tests/test_build7.py).

  python3 -B -m unittest discover -s action/tests -v

Nothing is changed in action.yml, wrapper/ or vendor/. The detector runs as the Action runs it (wrapper.launcher,
-E -s -B), so no __pycache__ is written under vendor/. action.yml is read with the bundled PyYAML in a child process
(so these tests do not depend on a PyYAML installed for the test interpreter). Paid runs use the T-5 pipeline with
test identifiers patched in memory and the fake licence server on 127.0.0.1; nothing reaches Polar.

  Published  no [DRAFT] / [UNSET] / [LEGAL REVIEW] / [PHASE 2] marker left (T-13); each document's header names the
             published repository and version; the licences' applicability sentences; the disclosures kept
  Tables     README inputs / outputs / licence states / exit codes / diff and org gates / skip reasons / files written
             vs action.yml, the wrapper's constants and functions, and free and paid runs of the three modes
  Targets    the discovery lists, the 20-target limit, a Dockerfile on its own, the `targets` syntax
  Numbers    every number the documents state vs the constant that makes it so; the data sent to the licence service
  Bundle     versions, snapshots (cells, hashes, binding, the stale date by a run), third-party material
  Text       the GATE 2 disclosure and the product description vs the design (§13.1, §13.3); the free licence's
             nine sections; the paid terms' ten outline items; no text taken from the earlier products' licences
"""
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
DEV_REPO = os.path.dirname(ACTION)
VENDOR = os.path.join(ACTION, "vendor")
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)

import polar_fake as F  # noqa: E402
import test_t5_wiring as T5  # noqa: E402
from test_t2_scan import AT, S3_BASE, S3_OVERRIDE, Scan, bench_case, need_bench  # noqa: E402
from wrapper import __main__ as entry  # noqa: E402
from wrapper import (diff, exitcode, junit, launcher, licence, licence_config, licence_state as LS,  # noqa: E402
                     licence_verify as LV, org, polar, render, sarif, selection)

PY = sys.executable
DOCS = ("README.md", "EULA.md", "LICENSE-PAID-TERMS.md", "SNAPSHOTS.md", "THIRD_PARTY.md")
DESIGN = os.environ.get("IC_DESIGN_PATH") or os.path.join(DEV_REPO, "BUSINESS-PHASE1-DESIGN.md")
EARLIER_EULAS = [os.path.join(os.path.dirname(DEV_REPO), p, "action", "EULA.md") for p in ("RepoScope", "FlagBound")]
CLEAN = {"compose.yaml": "services:\n  agent:\n    image: alpine\n    network_mode: none\n"}
FINDING = {"compose.yaml": S3_BASE, "compose.override.yaml": S3_OVERRIDE}
MISSING_OVERRIDE = {
    ".devcontainer/devcontainer.json": '{\n  "name": "x",\n  "dockerComposeFile": ["../compose.yaml", '
                                       '"../compose.agent.yaml"],\n  "service": "agent"\n}\n',
    "compose.yaml": S3_BASE}
WARN_TEXT = "This also covers a referenced file that was not supplied and a stale vendor snapshot."
_TMP = {"root": None, "yml": None}


def setUpModule():
    _TMP["root"] = tempfile.mkdtemp(prefix="ic-t9-")
    T5._TMP["root"] = _TMP["root"]       # the T-5 pipeline puts its temporary trees there


def tearDownModule():
    shutil.rmtree(_TMP["root"], ignore_errors=True)


# ------------------------------------------------------------------------------------------------ helpers
def read(name, base=ACTION):
    with open(os.path.join(base, name), encoding="utf-8") as fh:
        return fh.read()


def sha256_file(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def flat(text):
    """Markdown with blockquote markers removed and whitespace folded, for phrase checks across wrapped lines."""
    return re.sub(r"\s+", " ", re.sub(r"(?m)^>[ \t]?", "", text)).strip()


def section(text, heading, level=2):
    m = re.search(r"^%s %s\n(.*?)(?=^#{1,%d} |\Z)" % ("#" * level, re.escape(heading), level), text, re.S | re.M)
    if not m:
        raise AssertionError("section %r not found" % heading)
    return m.group(1)


def cells(line):
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]


def tables(block):
    out, cur = [], None
    for line in block.splitlines() + [""]:
        if line.startswith("|"):
            if cur is None:
                cur = [cells(line), [], False]
            elif re.match(r"^\|(\s*-+\s*\|)+\s*$", line):
                cur[2] = True
            elif cur[2]:
                cur[1].append(cells(line))
        elif cur is not None:
            out.append((cur[0], cur[1]))
            cur = None
    return out


def table(block, *header):
    for head, rows in tables(block):
        if tuple(head[:len(header)]) == header:
            return rows
    raise AssertionError("no table with header %r" % (header,))


def code(cell):
    m = re.match(r"`([^`]+)`", cell)
    if not m:
        raise AssertionError("cell does not start with a code value: %r" % cell)
    return m.group(1)


def ticks(text):
    return re.findall(r"`([^`]+)`", text)


def action_yml():
    """action.yml, parsed by the bundled PyYAML in a child process (never imported into this process)."""
    if _TMP["yml"] is None:
        prog = ("import sys, json; sys.path[0] = sys.argv[1]; import yaml; "
                "print(json.dumps(yaml.safe_load(open(sys.argv[2], encoding='utf-8'))))")
        p = subprocess.run([PY, "-E", "-s", "-B", "-c", prog, VENDOR, os.path.join(ACTION, "action.yml")],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        _TMP["yml"] = json.loads(p.stdout.decode("utf-8"))
    return _TMP["yml"]


def step(doc, sid):
    return next(s for s in doc["runs"]["steps"] if s.get("id") == sid)


def manifest():
    with open(os.path.join(VENDOR, "MANIFEST.json"), encoding="utf-8") as fh:
        return json.load(fh)


def vendor_constant(rel, name):
    m = re.search(r'^%s = "([^"]+)"' % name, read(rel, VENDOR), re.M)
    return m.group(1)


MARKER_START = re.compile(r"\[(DRAFT|UNSET|LEGAL REVIEW|PHASE 2)\b")


def markers(text):
    """Every marker [DRAFT…], [UNSET…], [LEGAL REVIEW…], [PHASE 2…] with its full text (nested brackets allowed)."""
    out = []
    for m in MARKER_START.finditer(text):
        depth, i = 0, m.start()
        while i < len(text):
            if text[i] == "[":
                depth += 1
            elif text[i] == "]":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            raise AssertionError("unclosed marker at %r" % text[m.start():m.start() + 60])
        out.append(text[m.start():i + 1])
    return out


class ScanMixin(object):
    def scan(self, files=None, **kw):
        s = Scan(files, **kw).run()
        self.addCleanup(s.cleanup)
        return s


class PaidMixin(object):
    """The T-5 pipeline with test identifiers and the fake licence server (a valid key: paid)."""

    @classmethod
    def setUpClass(cls):
        cls.fake = F.FakePolar()
        cls.store = {}

    @classmethod
    def tearDownClass(cls):
        cls.fake.close()

    def paid(self, files, name="t9-paid", **kw):
        k = F.key(name)
        self.fake.behaviours[k] = ("200", F.FAR_EXPIRY)
        p = T5.Pipeline(self.fake, self.store, files, key=k, **kw).run()
        self.assertEqual(p.outputs["licence"]["tier"], "paid")
        return p


# ================================================================================================== published (T-13)
ACTION_REPO = "NagaYu/isocheck-action"
FIRST_VERSION = "v1.0.0"
PUBLISHED_DOCS = DOCS + ("DEVELOPMENT.md",)
GATE2_RESULTS = ("regression benches (holdouts v1–v4: no case changed; holdout v5: no class verdict differed from the "
                 "SPEC-derived expectations, 410/410; the dev bench of 48 cases: the GATE 1 numbers were met), "
                 "recorded in the [`v1.1.0` release notes](https://github.com/NagaYu/isocheck/releases/tag/v1.1.0).")
# The applicability sentences (T-13, BUSINESS-PHASE2-13.md). GrantLock was published without a test that fixes them;
# these fail if a document goes back to a "not in force" draft or names another repository or first version.
EULA_APPLIES = ("This licence applies to the IsoCheck Action published in `NagaYu/isocheck-action`, from its first "
                "published version, `v1.0.0`.")
TERMS_APPLIES = ("These terms apply to licence keys for the IsoCheck Action published in `NagaYu/isocheck-action`, "
                 "from its first published version, `v1.0.0`.")
TERMS_VERSION = "Terms version: 1, published with the IsoCheck Action `v1.0.0`."
DRAFT_PHRASES = ("Not published", "not published yet", "Not in force", "not in force", "Draft 0", "this draft",
                 "before publication", "must be resolved", "not for sale yet", "(working name)", "<owner>",
                 "<action-repo>", "Business Phase 2", "business Phase 2")
NO_LAWYER = {"README.md": "have not been reviewed by a lawyer, and nothing here is legal advice.",
             "EULA.md": "This licence has not been reviewed by a lawyer, and nothing in it is legal advice.",
             "LICENSE-PAID-TERMS.md": "These terms have not been reviewed by a lawyer, and nothing in them is legal "
                                      "advice."}


def header(name):
    """The quoted header under a document's title, without the quote marks."""
    lines = read(name).splitlines()[1:]
    out = []
    for ln in lines:
        if ln.startswith(">"):
            out.append(ln[1:].strip())
        elif out:
            break
    return "\n".join(out)


class Published(unittest.TestCase):
    def test_no_marker_is_left(self):
        for name in PUBLISHED_DOCS:
            with self.subTest(doc=name):
                self.assertEqual(markers(read(name)), [])
                self.assertNotIn("[DRAFT", read(name))
                self.assertNotIn("[LEGAL REVIEW", read(name))

    def test_headers_describe_the_published_state(self):
        for name in PUBLISHED_DOCS:
            with self.subTest(doc=name):
                h = flat(header(name))
                self.assertTrue(h, "no header")
                self.assertIn("`%s`" % ACTION_REPO, h)
                self.assertIn("`%s`" % FIRST_VERSION, h)
                self.assertRegex(h, r"first published version")
                for phrase in DRAFT_PHRASES:
                    self.assertNotIn(phrase, h)

    def test_no_pre_publication_wording_in_the_customer_documents(self):
        for name in DOCS:
            text = read(name)
            for phrase in DRAFT_PHRASES:
                with self.subTest(doc=name, phrase=phrase):
                    self.assertNotIn(phrase, text)

    def test_licence_documents_disclose_no_lawyer_review(self):
        for name, sentence in NO_LAWYER.items():
            with self.subTest(doc=name):
                self.assertIn(sentence, flat(header(name)))

    def test_eula_applicability_sentence(self):
        eula = read("EULA.md")
        self.assertTrue(eula.startswith("# IsoCheck Action — Free Use Licence\n\n> "))
        self.assertTrue(flat(header("EULA.md")).startswith(EULA_APPLIES + " "))
        self.assertIn('IsoCheck GitHub Action (`%s`, here "the Action")' % ACTION_REPO,
                      flat(section(eula, "1. What this licence is for")))

    def test_paid_terms_applicability_sentence(self):
        terms = read("LICENSE-PAID-TERMS.md")
        self.assertTrue(terms.startswith("# IsoCheck Action — Paid Licence Terms\n\n> "))
        self.assertTrue(flat(header("LICENSE-PAID-TERMS.md")).startswith(TERMS_APPLIES + " "))
        self.assertEqual(len(re.findall(r"^Terms version: .*$", terms, re.M)), 1)
        self.assertIn("\n%s\n" % TERMS_VERSION, terms)
        self.assertIn('version 1.x (`%s`)' % ACTION_REPO, flat(terms))

    def test_identifiers_follow_licence_config(self):
        readme, terms = read("README.md"), read("LICENSE-PAID-TERMS.md")
        unset = (licence_config.ORGANIZATION_ID is None or licence_config.BENEFIT_ID is None)
        self.assertFalse(unset, "the published build carries the production identifiers (T-11)")
        self.assertTrue(licence.identifiers_set(licence_config.ORGANIZATION_ID, licence_config.BENEFIT_ID))
        for name in DOCS:
            self.assertNotIn("UNSET", read(name))
        self.assertNotIn("FREE_UNCONFIGURED`, whatever key", flat(readme))
        self.assertIn("**The Polar organisation and benefit identifiers of this build are set**", flat(readme))
        self.assertIn('product "IsoCheck CI Licence (12 months)"', flat(terms))

    def test_uses_lines_name_the_published_repository(self):
        readme = read("README.md")
        own = [u for u in re.findall(r"uses: ([^\s`]+)", readme) if not u.startswith("actions/")]
        self.assertTrue(own)
        self.assertEqual(set(own), {"%s@v1" % ACTION_REPO})
        self.assertTrue(readme.startswith("# IsoCheck Action\n"))

    def test_action_yml_header_and_name(self):
        """T-13: the published action.yml names itself; no local-build or provisional wording (comments included)."""
        yml = read("action.yml")
        self.assertEqual(action_yml()["name"], "IsoCheck")
        self.assertNotIn("Local build", action_yml()["description"])
        for phrase in ("LOCAL BUILD", "Not published", "working name", "provisional", "undecided"):
            self.assertNotIn(phrase, yml)
        self.assertIn(ACTION_REPO, yml.splitlines()[0])

    def test_phase2_results_are_filled_in(self):
        readme = read("README.md")
        self.assertNotIn("PHASE 2", readme)
        gate = flat(section(readme, "GATE 2 for this version: FAIL (disclosed, not re-run)"))
        self.assertIn(flat(GATE2_RESULTS), gate)
        self.assertIn("The records are in the public repository `NagaYu/isocheck` at the tag `v1.1.0`.", gate)

    def test_disclosures_are_kept(self):
        readme = flat(read("README.md"))
        gate = flat(section(read("README.md"), "GATE 2 for this version: FAIL (disclosed, not re-run)"))
        self.assertIn("**The GATE 2 record for this detector is FAIL (v5).**", gate)
        self.assertIn("**v5 (82 cases): FAIL**", gate)
        self.assertIn("GATE 2 for this detector is FAIL (v5)", flat(section(read("README.md"), "Limits")))
        how = flat(section(read("README.md"), "How the Action runs"))
        self.assertIn("the verdict JSON and the other files are the same bytes on Windows as on Linux and macOS", how)
        self.assertIn("(cp1252) with CRLF line endings", how)
        self.assertIn("On all three the verdict JSON was byte-identical", how)
        self.assertIn("go stale on 2027-03-19", readme)
        self.assertIn("2027-03-19", read("SNAPSHOTS.md"))


# ================================================================================================== sales start
# The sales start (BUSINESS-SALES-START.md): the README's price line names the checkout, the support contact is the
# product's own alias (never a personal address), and MANIFEST records the public release the bundle is tied to.
CURRENT_VERSION = "v1.0.2"
CHECKOUT_URL = "https://buy.polar.sh/polar_cl_Wv8g8vsFFHTPExyv3x4oS1ErvBbsTKUjmg9I021cgqi"
SUPPORT = "isocheck@icloud.com"
PUBLIC_RELEASE = {"repo": "NagaYu/isocheck", "tag": "v1.1.0", "commit": "d9c675e4c941f9c442725b19e4e24ac604c3af51"}
NOT_ON_SALE = ("checkout link is not published", "not published in this README", "sales have not started",
               "sales start", "not on sale", "not for sale", "not sold yet", "cannot be bought")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


class SalesStart(unittest.TestCase):
    def test_price_line_names_the_checkout(self):
        paid = flat(section(read("README.md"), "Free and paid"))
        self.assertIn("Licence keys are sold through Polar, the merchant of record. Buy a licence key: <%s>"
                      % CHECKOUT_URL, paid)
        self.assertRegex(CHECKOUT_URL, r"^https://buy\.polar\.sh/polar_cl_[A-Za-z0-9]+$")
        self.assertEqual(read("README.md").count(CHECKOUT_URL), 1)

    def test_no_not_on_sale_wording(self):
        for name in PUBLISHED_DOCS + ("action.yml",):
            low = flat(read(name)).lower()
            for phrase in NOT_ON_SALE:
                with self.subTest(doc=name, phrase=phrase):
                    self.assertNotIn(phrase.lower(), low)

    def test_support_contact_is_the_alias(self):
        self.assertIn("Contact for questions and reports: %s." % SUPPORT, flat(section(read("README.md"), "Limits")))
        self.assertEqual(flat(section(read("EULA.md"), "9. Contact")), "Questions and reports: %s." % SUPPORT)
        self.assertIn("Report vulnerabilities by e-mail to %s (the contact in `EULA.md` §9). No response time is "
                      "promised." % SUPPORT,
                      flat(section(read("LICENSE-PAID-TERMS.md"), "8. Security vulnerabilities (outline item 5)")))
        for name in PUBLISHED_DOCS + ("action.yml",):
            with self.subTest(doc=name):
                self.assertEqual(set(EMAIL.findall(read(name))) - {SUPPORT}, set())
                self.assertNotIn("portfolio", read(name))
                self.assertNotIn("No private channel", read(name))

    def test_public_release_is_recorded(self):
        rel = manifest()["public_release"]
        self.assertEqual({k: rel[k] for k in PUBLIC_RELEASE}, PUBLIC_RELEASE)
        self.assertEqual(rel["isocheck_tree"], manifest()["source"]["isocheck_tree"])
        self.assertNotIn("not released", rel["state"])
        self.assertTrue(rel["state"].startswith("released 2026-12-07"))

    def test_first_version_and_terms_version_are_unchanged(self):
        # the sales start is v1.0.1; the applicability sentences keep naming the first published version
        self.assertIn(EULA_APPLIES, flat(header("EULA.md")))
        self.assertIn(TERMS_APPLIES, flat(header("LICENSE-PAID-TERMS.md")))
        self.assertIn(TERMS_VERSION, read("LICENSE-PAID-TERMS.md"))
        self.assertNotIn(CURRENT_VERSION, read("EULA.md") + read("LICENSE-PAID-TERMS.md"))


class ActionFixRelease(unittest.TestCase):
    """The Action fix (ACTION-AUDIT.md §7) is published as CURRENT_VERSION: the README names it where it says what
    changed, in the exit-code note and in the runner sentence (measured again for this version)."""

    def test_changes_section_names_the_version(self):
        changes = flat(section(section(read("README.md"), "Versions"), "Changes in `%s`" % CURRENT_VERSION, level=3))
        self.assertIn("`%s` changes only the wrapper; the detector, its snapshots, the price and the terms are "
                      "unchanged." % CURRENT_VERSION, changes)
        for p in ("now fails the step", "inside the workspace", "does not read outside the tree", "`FREE_INVALID`",
                  "U+FFFD"):
            self.assertIn(p, changes)

    def test_exit_code_note_and_runner_sentence_name_the_version(self):
        self.assertIn("Before `%s`, a target whose files made the detector stop without a verdict" % CURRENT_VERSION,
                      flat(section(read("README.md"), "Exit codes")))
        how = flat(section(read("README.md"), "How the Action runs"))
        self.assertIn("Runners this version (`%s`) has been run on:" % CURRENT_VERSION, how)
        self.assertNotIn("Before this version", read("README.md"))


# ================================================================================================== action.yml
class Inputs(ScanMixin, unittest.TestCase):
    def rows(self):
        return table(section(read("README.md"), "Inputs"), "Input", "Tier", "Default", "Meaning")

    def test_names_and_order_are_action_yml(self):
        self.assertEqual([code(r[0]) for r in self.rows()], list(action_yml()["inputs"]))

    def test_defaults_are_action_yml_and_the_wrapper(self):
        ins = action_yml()["inputs"]
        for r in self.rows():
            name, default = code(r[0]), r[2]
            with self.subTest(input=name):
                want = ins[name].get("default", "")
                if want == "":
                    self.assertTrue(default.startswith("empty"), default)
                else:
                    self.assertEqual(code(default), want)
                key = name.replace("-", "_")
                if key in entry.DEFAULTS:       # the value the wrapper applies to an empty input
                    self.assertEqual(want, entry.DEFAULTS[key])
                if key in entry.DIFF_DEFAULTS and key != "fail_on":
                    self.assertEqual(want, entry.DIFF_DEFAULTS[key])
        cell = {code(r[0]): r for r in self.rows()}
        self.assertEqual(ticks(cell["fail-on"][2]), ["diff", entry.DIFF_DEFAULTS["fail_on"], "org",
                                                     org.DEFAULT_FAIL_ON])
        self.assertEqual(code(cell["max-repos"][2]), str(org.DEFAULT_MAX_REPOS))
        self.assertIn("$RUNNER_TEMP/" + entry.OUT_DIR_DEFAULT, cell["out-dir"][2])
        self.assertIn("UTC date", cell["analyzed-at"][2])
        self.assertEqual(ticks(cell["head-path"][2]), ["path"])

    def test_documented_values_are_the_wrapper_choices(self):
        cell = {code(r[0]): r[3] for r in self.rows()}
        for key, choices in entry.CHOICES.items():
            with self.subTest(input=key):
                self.assertTrue(set(choices) <= set(ticks(cell[key.replace("_", "-")])),
                                (choices, ticks(cell[key.replace("_", "-")])))

    def test_every_input_reaches_the_step_that_uses_it(self):
        doc = action_yml()
        scan_env = step(doc, "scan")["env"]
        for name in doc["inputs"]:
            var = "IC_" + name.upper().replace("-", "_")
            with self.subTest(input=name):
                if name == "licence-key":    # the licence steps only (the scan step never has the key)
                    self.assertNotIn(var, scan_env)
                    for sid in ("licence-prep", "licence"):
                        self.assertEqual(step(doc, sid)["env"][var], "${{ inputs.licence-key }}")
                    continue
                self.assertEqual(scan_env[var], "${{ inputs.%s }}" % name)
        self.assertTrue(set(entry.ENV.values()) <= set(scan_env))

    def test_tiers_are_what_the_free_tier_ignores(self):
        """'paid' inputs: an invalid value changes nothing in the free tier. 'both' inputs: an invalid value is an
        input error (exit 2) in the free tier too."""
        rows = {code(r[0]): r[1] for r in self.rows()}
        bogus = {"base-path": "no/such/dir", "repos": "no/such/repo", "repos-file": "no/such/file",
                 "max-repos": "zero", "fail-on": "bogus", "fail-on-claim-withdrawn": "maybe",
                 "fail-on-claim-added": "maybe"}
        self.assertEqual({n for n, t in rows.items() if t == "paid"}, set(bogus))
        for name, val in sorted(bogus.items()):
            for mode in ("scan", "diff", "org"):
                with self.subTest(input=name, mode=mode):
                    s = self.scan(CLEAN, mode=mode, **{name.replace("-", "_"): val})
                    self.assertEqual((s.code, s.record["config_errors"]), (0, []))
        both_bad = {"mode": "Scan", "fail-severity": "high", "indeterminate": "ignore", "analyzed-at": "2026-13-01",
                    "on-licence-loss": "never", "on-input-error": "ignore", "on-error": "ignore",
                    "path": "no/such/dir", "targets": "no colon here"}
        for name, val in sorted(both_bad.items()):
            with self.subTest(input=name):
                self.assertEqual(rows[name], "both")
                s = self.scan(CLEAN, **{name.replace("-", "_"): val})
                self.assertEqual(s.code, 2)
                self.assertTrue(s.record["config_errors"])
                self.assertIn("**Invalid input; nothing was scanned (exit 2).**", s.summary)
        s = self.scan(CLEAN, mode="diff", head_path="no/such/dir")
        self.assertEqual((rows["head-path"], s.code), ("both", 2))


class PaidInputs(PaidMixin, unittest.TestCase):
    def test_paid_inputs_are_checked_when_their_mode_runs(self):
        p = self.paid(FINDING, base_files=CLEAN, mode="diff", fail_on="bogus")
        self.assertEqual(p.code, 2)
        self.assertIn("fail-on: 'bogus' is not one of " + ", ".join(diff.FAIL_ON), p.summary)
        p = self.paid({"repos/a/" + k: v for k, v in CLEAN.items()}, mode="org", repos="repos/a\n", max_repos="0")
        self.assertEqual(p.code, 2)
        p = self.paid(CLEAN, mode="scan", fail_on="bogus", max_repos="zero")   # not the mode: ignored
        self.assertEqual(p.code, 0)


class Outputs(ScanMixin, PaidMixin, unittest.TestCase):
    def rows(self):
        return table(section(read("README.md"), "Outputs"), "Output", "Tier", "Value")

    def test_names_order_and_values_are_action_yml(self):
        outs = action_yml()["outputs"]
        self.assertEqual([code(r[0]) for r in self.rows()], list(outs))
        for name, o in outs.items():
            self.assertEqual(o["value"], "${{ steps.scan.outputs.%s }}" % name)

    def test_free_run(self):
        s = self.scan(FINDING)
        for r in self.rows():
            name, tier = code(r[0]), r[1]
            with self.subTest(output=name):
                self.assertIn(name, s.outputs)
                if tier == "paid":
                    self.assertEqual(s.outputs[name], "")
                else:
                    self.assertEqual(tier, "both")
        self.assertEqual((s.outputs["licence-state"], s.outputs["exit-code"], s.outputs["finding-count"]),
                         ("FREE_UNCONFIGURED", "1", "1"))
        self.assertEqual(s.outputs["analyzed-at"], AT)
        self.assertTrue(s.outputs["report-paths"].endswith("/reports/1.json"))

    def test_paid_outputs_by_mode(self):
        """Each paid output is set in exactly the modes its README cell names."""
        rows = {code(r[0]): r for r in self.rows() if r[1] == "paid"}
        runs = {"scan": self.paid(FINDING),
                "diff": self.paid(FINDING, base_files=CLEAN, mode="diff"),
                "org": self.paid({"repos/a/" + k: v for k, v in FINDING.items()}, mode="org", repos="repos/a\n")}
        for name, r in rows.items():
            documented = {t for t in ticks(r[2].split(":", 1)[0]) if t in ("scan", "diff", "org")}
            with self.subTest(output=name):
                self.assertEqual({m for m, p in runs.items() if p.scan_out.get(name, "") != ""}, documented)
        self.assertEqual(runs["diff"].scan_out["gate"], "fail")
        self.assertEqual(runs["org"].scan_out["gate"], "pass")
        self.assertEqual(runs["scan"].scan_out["licence-state"], "PAID_VERIFIED")
        self.assertEqual(runs["diff"].scan_out["exit-code"], "1")


# ================================================================================================== exit codes
class ExitCodes(ScanMixin, unittest.TestCase):
    def test_per_target_table(self):
        sec = section(read("README.md"), "Exit codes")
        rows = table(sec, "Detector (per target)", "Action")
        self.assertEqual([r[0].split(" ")[0] for r in rows], ["`0`", "`1`", "`3`", "`2`", "no"])
        d = dict(entry.DEFAULTS)
        tc = exitcode.target_code
        self.assertEqual(tc("verdict", 0, d), 0)
        self.assertEqual(tc("verdict", 1, d), 1)
        self.assertEqual((tc("verdict", 3, d), tc("verdict", 3, dict(d, indeterminate="fail"))), (0, 3))
        self.assertEqual((tc("input-error", 2, d), tc("input-error", 2, dict(d, on_input_error="warn"))), (2, 0))
        self.assertEqual((tc("internal", None, d), tc("internal", None, dict(d, on_error="fail"))), (0, 2))
        self.assertIn("**2 > 1 > 3 > 0**", sec)
        self.assertEqual(exitcode.ORDER, (2, 1, 3, 0))
        # report-only: 1 and 3 become 0, input errors keep 2
        self.assertEqual([tc("verdict", c, d, report_only=True) for c in (0, 1, 3)], [0, 0, 0])
        self.assertEqual(tc("input-error", 2, d, report_only=True), 2)
        self.assertIn("`1` and `3` become `0`; input errors keep their meaning", flat(sec))

    def test_licence_loss(self):
        sec = flat(section(read("README.md"), "Exit codes"))
        self.assertEqual(entry.LOST_STATES, ("FREE_INVALID", "FREE_EXPIRED"))
        self.assertIn("a run whose state is `FREE_INVALID` or `FREE_EXPIRED` exits at least `1` (an input error keeps "
                      "`2`), in any mode", sec)

    def test_what_indeterminate_warn_lets_through(self):
        """The README's three cases, each run: INDETERMINATE only -> exit 0 and the warning; fail -> 3."""
        need_bench()
        note = flat(section(read("README.md"), "Exit codes"))
        for phrase in ("a firewall that a lifecycle script runs", "a referenced file that was not supplied",
                       "a stale vendor snapshot", "2027-03-19", "set `indeterminate: fail`"):
            self.assertIn(phrase, note)
        fw, _m = bench_case("devcontainer/dc-a1-firewall-shape")
        fw_files = {".devcontainer/" + n: read(n, fw) for n in ("devcontainer.json", "Dockerfile")}
        st, _m = bench_case("dockerfile/df-a1-sandbox-template")
        cases = {"lifecycle firewall": (fw_files, {}, "a firewall"),
                 "referenced file not supplied": (MISSING_OVERRIDE, {}, "a referenced file was not supplied"),
                 "stale snapshot": ({"Dockerfile": read("Dockerfile", st)},
                                    {"targets": "sandbox: Dockerfile\n", "analyzed_at": "2027-03-19"},
                                    "stale vendor snapshot")}
        for label, (files, kw, why) in cases.items():
            with self.subTest(case=label):
                s = self.scan(files, **kw)
                v = s.record["targets"][0]["verdict"]
                self.assertEqual((s.outputs["exit-code"], s.code), ("3", 0))
                self.assertIn(WARN_TEXT, "\n".join(s.annotations()))
                notes = " ".join((f.get("note") or "") + " " + " ".join(f.get("facts") or [])
                                 for f in v["findings"] if f["verdict"] == "INDETERMINATE").lower()
                self.assertIn(why.lower().split()[-1], notes)
                self.assertEqual(self.scan(files, indeterminate="fail", **kw).code, 3)


# ================================================================================================== modes
class Modes(ScanMixin, PaidMixin, unittest.TestCase):
    def test_diff_gate_table(self):
        sec = section(read("README.md"), "Modes")
        rows = table(sec, "`fail-on` (diff)", "Fails (exit 1) when")
        self.assertEqual([code(r[0]) for r in rows], list(diff.FAIL_ON))
        self.assertEqual([code(r[0]) for r in rows if "(default)" in r[0]], [entry.DIFF_DEFAULTS["fail_on"]])
        rows = table(sec, "`fail-on` (org)", "Fails when")
        self.assertEqual([code(r[0]) for r in rows], list(org.FAIL_ON))
        self.assertEqual([code(r[0]) for r in rows if "(default)" in r[0]], [org.DEFAULT_FAIL_ON])

    def test_change_kinds(self):
        sec = section(read("README.md"), "Modes")
        names = [code(r[0]) for r in table(sec, "Change", "When")]
        self.assertEqual(names, ["regression", "improvement", "unordered", "claim-withdrawn", "claim-added"])
        self.assertEqual((diff.class_change("PASS", "FINDING"), diff.class_change("FINDING", "PASS"),
                          diff.class_change("PASS", "NOT_APPLICABLE")), ("regression", "improvement", "unordered"))
        src = read("wrapper/diff.py")
        for n in ("claim-withdrawn", "claim-added", "target-added", "target-removed", "changed_unordered",
                  "loosening", "tightening", "files_change"):
            self.assertIn('"%s"' % n, src)
            self.assertIn("`%s`" % n, sec)
        self.assertEqual(list(diff.ORDER), ["PASS", "INDETERMINATE", "FINDING"])
        self.assertIn("`PASS` < `INDETERMINATE` < `FINDING`", sec)

    def test_diff_run(self):
        """The README's diff: a pull request that adds an override reopening egress fails the default gate."""
        p = self.paid(FINDING, base_files={"compose.yaml": S3_BASE}, mode="diff")
        with open(p.scan_out["diff-path"], encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["schema"], diff.SCHEMA)
        t = doc["targets"][0]
        self.assertEqual(t["files_change"]["added"], ["compose.override.yaml"])
        s3 = next(c for c in t["classes"] if c["class"] == "S3")
        self.assertEqual((s3["base"], s3["head"], s3["change"]), ("PASS", "FINDING", "regression"))
        self.assertTrue(any(e["field"] == "egress.mode" and e["source"] == "compose.override.yaml"
                            for e in t["loosening"]))
        self.assertEqual((p.code, p.scan_out["gate"]), (1, "fail"))
        q = self.paid(FINDING, base_files={"compose.yaml": S3_BASE}, mode="diff", fail_on="none")
        self.assertEqual((q.code, q.scan_out["gate"]), (0, "pass"))

    def test_free_diff_and_org_are_report_only(self):
        sec = flat(section(read("README.md"), "Modes"))
        self.assertIn(render.DIFF_FALLBACK_WHY, sec)
        for mode in ("diff", "org"):
            with self.subTest(mode=mode):
                s = self.scan(FINDING, mode=mode)
                self.assertEqual((s.code, s.outputs["exit-code"]), (0, "1"))
                self.assertEqual(self.scan(FINDING, mode=mode, targets="x: missing.yaml\n").code, 2)

    def test_org_skip_reasons_and_limits(self):
        sec = section(read("README.md"), "Modes")
        rows = table(sec, "Reason", "When")
        self.assertEqual({code(r[0]): r[1] for r in rows},
                         {k: v[0].upper() + v[1:] for k, v in org.SKIP_REASONS.items()})
        self.assertIn("(the first %d, then how many more)" % org.LIST_LIMIT, flat(sec))
        self.assertIn("at most `max-repos` (default %d)" % org.DEFAULT_MAX_REPOS, flat(sec))
        self.assertEqual(org.MAX_TARGETS_PER_REPO, selection.MAX_DISCOVERED)


# ================================================================================================== targets
class Targets(ScanMixin, unittest.TestCase):
    def test_discovery_lists(self):
        sec = section(read("README.md"), "Targets")
        f = flat(sec)
        one = f.split("1. devcontainer:")[1].split("2. Compose:")[0]
        two = f.split("2. Compose:")[1].split("3. Names")[0]
        self.assertEqual(ticks(one)[:3], list(selection.DEVCONTAINER_FIXED) + [".devcontainer/<dir>/devcontainer.json"])
        self.assertEqual(selection.DEVCONTAINER_DIR + "/<dir>/" + selection.DEVCONTAINER_NAME, ticks(one)[2])
        tk = ticks(two)
        self.assertEqual(tk[:4], list(selection.COMPOSE_FILES))
        self.assertEqual(tk[4:8], list(selection.COMPOSE_OVERRIDES))
        self.assertIn("at most %d targets per tree" % selection.MAX_DISCOVERED, flat(sec))

    def test_targets_syntax_errors(self):
        for bad in ("no colon", ": a.yaml", "x:", "x: a.yaml\nx: b.yaml", "x: /abs.yaml", "x: ../out.yaml"):
            with self.subTest(targets=bad):
                with self.assertRaises(selection.TargetsError):
                    selection.parse_targets(bad)

    def test_dockerfile_alone_is_not_discovered(self):
        files = {"Dockerfile": "FROM alpine\n# isolated sandbox, no egress\n"}
        s = self.scan(files)
        self.assertEqual((s.code, s.record["targets"]), (0, []))
        self.assertIn("**No target was found.**", s.summary)
        s = self.scan(files, targets="img: Dockerfile\n")
        self.assertEqual(len(s.record["targets"]), 1)
        self.assertIn("**A Dockerfile on its own.**", read("README.md"))

    def test_compose_covered_by_devcontainer_is_a_duplicate(self):
        files = {".devcontainer/devcontainer.json": '{"dockerComposeFile": "../compose.yaml", "service": "agent"}\n',
                 "compose.yaml": S3_BASE}
        s = self.scan(files)
        self.assertEqual([t["name"] for t in s.record["targets"]], [".devcontainer/devcontainer.json"])
        self.assertEqual([x["reason"] for x in s.record["skipped"]], ["duplicate"])
        self.assertIn("(recorded as `duplicate`)", flat(section(read("README.md"), "Targets")))


# ================================================================================================== licence, data
class LicenceAndData(PaidMixin, unittest.TestCase):
    def test_states_table(self):
        rows = table(section(read("README.md"), "Licence states"), "`licence-state`", "Tier", "When")
        self.assertEqual(sorted(code(r[0]) for r in rows), sorted(LS.STATES))
        for r in rows:
            self.assertEqual(r[1], LS.mode(LS.make(code(r[0]))), r[0])
        self.assertIn("nothing is sent", {code(r[0]): r[2] for r in rows}["FREE_UNCONFIGURED"])

    def test_numbers(self):
        readme = flat(read("README.md"))
        terms = flat(read("LICENSE-PAID-TERMS.md"))
        self.assertIn("its %d-day grace period" % LS.GRACE_DAYS, readme)
        self.assertIn("for %d days after the expiry date" % LS.GRACE_DAYS, readme)
        self.assertIn("from %d days before the expiry date" % LS.NOTICE_DAYS, readme)
        self.assertEqual(licence.FRESH, _dt.timedelta(hours=24))
        self.assertIn("less than 24 hours old", readme)
        self.assertIn("for 24 hours", readme)
        self.assertIn("up to %d attempts, %d seconds in all" % (LV.MAX_ATTEMPTS, LV.TOTAL_BUDGET_S), readme)
        self.assertIn("`%s%s`" % (polar.PRODUCTION, polar.PATH), readme)
        k, prefix = licence.cache_keys("ab" * 32, _dt.datetime(2026, 12, 5, tzinfo=_dt.timezone.utc))
        self.assertEqual((prefix, k), (licence.CACHE_PREFIX + "ab" * 16 + "-", prefix + "20261205"))
        self.assertIn("`%s<first 32 hex digits of sha256(provider, organisation id, key)>-<UTC date>`"
                      % licence.CACHE_PREFIX, readme)
        self.assertIn("first 8 hex digits of the key's hash", readme)
        for text in (readme, terms):
            self.assertIn("US$240", text)
            self.assertIn("12 months", text)
        self.assertIn("The %d-day expiry notice, the %d-day grace period after expiry, the 24-hour cache"
                      % (LS.NOTICE_DAYS, LS.GRACE_DAYS), terms)

    def test_what_is_sent(self):
        k = F.key("t9-sent")
        n = len(self.fake.requests)
        self.paid(CLEAN, name="t9-sent")
        reqs = [r for r in self.fake.requests[n:] if r.get("key") == k]
        self.assertEqual(len(reqs), 1)
        self.assertEqual(set(json.loads(reqs[0]["body"].decode("utf-8"))), {"key", "organization_id",
                                                                             "benefit_id"})
        self.assertNotIn("polar-version", reqs[0]["headers"])
        self.assertEqual(reqs[0]["path"], polar.PATH)
        self.assertIn("with exactly three values: the key, the organisation id and the benefit id",
                      flat(read("README.md")))
        self.assertIn("sends exactly three values — the key, the Action's organisation id and its benefit id",
                      flat(read("EULA.md")))

    def test_no_request_without_key_or_identifiers(self):
        n = len(self.fake.requests)
        p = T5.Pipeline(self.fake, {}, CLEAN, key=None).run()                       # configured, no key
        self.assertEqual((p.licence_json["state"], p.outputs["licence-prep"]["cache-key"]), ("FREE_NO_KEY", ""))
        k = F.key("t9-unconf")
        self.fake.behaviours[k] = ("200", F.FAR_EXPIRY)
        p = T5.Pipeline(self.fake, {}, CLEAN, key=k, configured=False).run()        # identifiers unset
        self.assertEqual(p.licence_json["state"], "FREE_UNCONFIGURED")
        self.assertEqual(len(self.fake.requests), n)


# ================================================================================================== bundle
class Bundle(unittest.TestCase):
    def test_versions(self):
        rows = table(section(read("README.md"), "Versions"), "Part", "Version", "Where it shows")
        v = {r[0]: r[1] for r in rows}
        m = manifest()
        self.assertEqual(code(v["The bundled detector"]), vendor_constant("isocheck/version.py", "ISOCHECK_VERSION"))
        self.assertEqual(code(v["The verdict JSON format"]), vendor_constant("isocheck/version.py", "SCHEMA_VERSION"))
        self.assertEqual(code(v["The verdict JSON format"]), launcher.SCHEMA_VERSION)
        self.assertEqual(code(v["PyYAML (bundled)"]), m["third_party"][0]["version"])
        self.assertEqual(code(v["Python on the runner"]), step(action_yml(), "py")["with"]["python-version"])
        self.assertEqual(code(v["This Action"]), CURRENT_VERSION)
        self.assertIn("`v1`", v["This Action"])
        self.assertEqual(ticks(v["The public command line it matches"])[0], m["public_release"]["repo"])
        self.assertEqual(ticks(v["The public command line it matches"])[1], m["public_release"]["tag"])
        self.assertIn("1.1.x", read("LICENSE-PAID-TERMS.md"))
        self.assertTrue(vendor_constant("isocheck/version.py", "ISOCHECK_VERSION").startswith("1.1."))

    def test_classes_table(self):
        rows = table(section(read("README.md"), "What it checks"), "Class", "What it finds", "Severity")
        self.assertEqual([r[0].strip("*") for r in rows], list(render.CLASSES))
        for r in rows:
            cls = r[0].strip("*")
            self.assertEqual(r[1].replace("`", ""), sarif.RULE_FULL[cls])
            self.assertEqual(r[2], sarif.CLASS_SEVERITY[cls])

    def test_how_the_action_runs(self):
        sec = flat(section(read("README.md"), "How the Action runs"))
        cmd = launcher.command("python", VENDOR, ["f"], AT, "High")
        self.assertEqual(cmd[1:7], ["-E", "-s", "-B", "-X", "utf8", "-c"])
        self.assertIn("`python -E -s -B -X utf8 -c <launcher>`", sec)
        self.assertIn("Windows runners: the Action runs Python in UTF-8 mode (`-X utf8`)", sec)
        self.assertIn("(cp1252) with CRLF line endings", sec)
        args = launcher.detector_args(VENDOR, ["f"], AT, "High")
        for flag in ("--json", "--snapshots", "--analyzed-at", "--fail-severity"):
            self.assertIn(flag, args)
            self.assertIn("`%s" % flag, sec)
        self.assertFalse(any(a.startswith("--indeterminate") for a in args))
        self.assertIn("never `--indeterminate`", sec)
        ref = launcher.reference_command("python3", VENDOR, ["<files…>"], "<D>", "<L>")
        written = flat(section(read("README.md"), "Files written"))
        self.assertIn("`%s --snapshots <the bundled snapshots>`" % " ".join(ref[:-2]), written)
        self.assertFalse(step(action_yml(), "py")["with"]["update-environment"])

    def test_files_written(self):
        rows = table(section(read("README.md"), "Files written"), "Path (under `out-dir`)", "Tier", "Content")
        paths = [code(r[0]) for r in rows]
        self.assertEqual(paths, ["%s/<n>.json" % entry.REPORTS_DIR, sarif.FILE_NAME, junit.FILE_NAME,
                                 "%s/%s/<n>.json" % (entry.REPORTS_DIR, entry.BASE_REPORTS), diff.FILE_NAME,
                                 "%s/%s/<i>/<n>.json" % (entry.REPORTS_DIR, org.REPORTS_SUBDIR), org.FILE_NAME])
        self.assertEqual(set(entry.PAID_FILES), {sarif.FILE_NAME, junit.FILE_NAME, diff.FILE_NAME, org.FILE_NAME})
        self.assertEqual((diff.SCHEMA, org.SCHEMA), ("isocheck.diff/v1", "isocheck.org-scan/v1"))
        for s in (diff.SCHEMA, org.SCHEMA):
            self.assertIn("`%s`" % s, read("README.md"))


class Snapshots(ScanMixin, unittest.TestCase):
    def snaps(self):
        d = os.path.join(VENDOR, "snapshots")
        out = {}
        for n in sorted(os.listdir(d)):
            with open(os.path.join(d, n), encoding="utf-8") as fh:
                out[n] = json.load(fh)
        return out

    def test_set_table(self):
        doc = read("SNAPSHOTS.md")
        rows = table(doc, "Snapshot", "Vendor", "Product class (as recorded)", "Captured", "`max_age_days`",
                     "Stale from (`analyzed_at`)")
        want = []
        for s in self.snaps().values():
            got = _dt.date.fromisoformat(s["retrieved_at"])
            stale = got + _dt.timedelta(days=int(s["max_age_days"]) + 1)
            want.append(["`%s`" % s["snapshot_id"], "`%s`" % s["vendor"], s["vendor_class"], s["retrieved_at"],
                         str(s["max_age_days"]), stale.isoformat()])
        self.assertEqual(rows, want)
        self.assertEqual({r[5] for r in rows}, {"2027-03-19"})
        self.assertEqual({r[3] for r in rows}, {"2026-11-18"})

    def test_cells_and_urls(self):
        rows = table(read("SNAPSHOTS.md"), "Snapshot", "S1", "S2", "S3", "S4", "S5", "Documentation cited")
        for r, s in zip(rows, self.snaps().values()):
            self.assertEqual(code(r[0]), s["snapshot_id"])
            cell = {e["class"]: e["verdict"] for e in s["entries"]}
            self.assertEqual(r[1:6], [cell[c] for c in render.CLASSES])
            urls = sorted({e["doc_url"] for e in s["entries"] if e.get("doc_url")})
            self.assertEqual(re.findall(r"<([^>]+)>", r[6]), urls)

    def test_hashes_are_the_manifest_and_the_files(self):
        rows = table(read("SNAPSHOTS.md"), "File", "git blob", "sha256")
        m = {f["path"]: f for f in manifest()["files"]}
        self.assertEqual(sorted(code(r[0]) for r in rows), sorted(self.snaps()))
        for r in rows:
            p = "snapshots/" + code(r[0])
            self.assertEqual((code(r[1]), code(r[2])), (m[p]["git_blob"], m[p]["sha256"]))
            self.assertEqual(code(r[2]), sha256_file(os.path.join(VENDOR, p)))
        self.assertIn("tree `%s`" % manifest()["source"]["snapshots_tree"][:8], read("SNAPSHOTS.md"))

    def test_binding(self):
        doc = read("SNAPSHOTS.md")
        sec = flat(section(doc, "How a snapshot is bound"))
        names = re.search(r"`<name>` is one of (.*?)\. ", sec).group(1)
        self.assertEqual(sorted(ticks(names)), sorted(s["vendor"] for s in self.snaps().values()))
        loader_src = read("isocheck/loader.py", VENDOR)
        markers_ = re.findall(r'\("([^"]+)", "docker-sandboxes"\)', loader_src)
        self.assertEqual(markers_, ["docker/sandbox-templates", "docker.io/docker/sandbox-templates"])
        for m_ in markers_:
            self.assertIn("`FROM %s…`" % m_ if m_.startswith("docker/") else "`%s…`" % m_, sec)
        self.assertIn('bound_by = "x-isocheck"', loader_src)
        self.assertIn('f"marker:FROM', loader_src)
        self.assertIn("`x-isocheck`", sec)
        self.assertIn("`marker:FROM <image>`", sec)
        for src, key in (("isocheck/parsers/compose.py", 'doc.get("x-isocheck")'),
                         ("isocheck/parsers/devcontainer.py", '.get("isocheck")')):
            self.assertIn(key, read(src, VENDOR))
        self.assertIn("`customizations.isocheck.vendor`", sec)

    def test_stale_from_2027_03_19_by_a_run(self):
        need_bench()
        st, _m = bench_case("dockerfile/df-a1-sandbox-template")
        files = {"Dockerfile": read("Dockerfile", st)}
        before = self.scan(files, targets="s: Dockerfile\n", analyzed_at="2027-03-18").record["targets"][0]["verdict"]
        after = self.scan(files, targets="s: Dockerfile\n", analyzed_at="2027-03-19").record["targets"][0]["verdict"]
        self.assertEqual([u["stale"] for u in before["snapshots_used"]], [False])
        self.assertEqual([u["stale"] for u in after["snapshots_used"]], [True])
        self.assertEqual(after["snapshots_used"][0]["bound_by"], "marker:FROM docker/sandbox-templates:claude-code")
        self.assertTrue(any("stale vendor snapshot" in (f.get("note") or "") for f in after["findings"]))
        self.assertEqual(after["exit_code"], 3)
        self.assertIn("every run with `analyzed_at` on or after **2027-03-19**", flat(read("SNAPSHOTS.md")))


class ThirdParty(unittest.TestCase):
    def test_bundled_rows(self):
        doc = read("THIRD_PARTY.md")
        m = manifest()
        yaml_files = [f for f in m["files"] if f["path"].startswith("yaml/")]
        tp = m["third_party"][0]
        self.assertEqual((tp["name"], tp["version"], tp["licence"], tp["files"]), ("PyYAML", "6.0.3", "MIT",
                                                                                 len(yaml_files)))
        self.assertIn("17 `.py` files and its `LICENSE`, %d files" % len(yaml_files), doc)
        self.assertEqual(sum(1 for f in yaml_files if f["path"].endswith(".py")), 17)
        self.assertIn(sha256_file(os.path.join(VENDOR, "yaml", "LICENSE")), doc)
        self.assertIn("The IsoCheck detector %s (%d files)" % (vendor_constant("isocheck/version.py",
                                                                               "ISOCHECK_VERSION"),
                                                               sum(1 for f in m["files"]
                                                                   if f["path"].startswith("isocheck/"))), doc)
        self.assertIn("tree `%s`" % m["source"]["isocheck_tree"][:8], doc)
        self.assertIn("commit `%s`" % m["source"]["commit"][:8], doc)
        self.assertIn("tree `%s`" % m["baseline"]["isocheck_tree"][:8], doc)
        self.assertEqual(sorted(e["path"] for e in m["exceptions"]), ["isocheck/epm.py", "isocheck/version.py"])
        self.assertIn("git blob `%s`" % m["vendor_license"]["git_blob"][:8], doc)
        self.assertIn("tree `%s`" % m["source"]["snapshots_tree"][:8], doc)

    def test_pins_are_action_yml(self):
        doc = read("THIRD_PARTY.md")
        rows = table(doc, "Action", "Pinned commit", "Release", "Licence")
        pins = {}
        for s in action_yml()["runs"]["steps"]:
            if "uses" in s:
                name, pin = s["uses"].split("@")
                pins.setdefault(pin, set()).add(name)
        documented = {code(r[1]): set(ticks(r[0])) for r in rows}
        self.assertEqual(documented, pins)
        yml = read("action.yml")
        for r in rows:
            rel = re.search(r"@%s\s+# (v[0-9.]+)" % code(r[1]), yml).group(1)
            self.assertEqual(r[2], rel)


# ================================================================================================== text
@unittest.skipUnless(os.path.isfile(DESIGN), "the design (BUSINESS-PHASE1-DESIGN.md) is not next to the Action")
class DesignText(unittest.TestCase):
    def design_block(self, heading, fence):
        d = read(os.path.basename(DESIGN), os.path.dirname(DESIGN))
        start = d.index("\n### %s\n" % heading)
        m = re.compile(r"^```%s\n(.*?)^```$" % fence, re.S | re.M).search(d, start)
        return m.group(1)

    def test_gate2_disclosure_is_the_design_text(self):
        block = self.design_block("13.1 README の節（英語。公開リポジトリ v1.1.0 と Action リポジトリの両方に置く）",
                                  "markdown")
        heading, body = block.split("\n", 1)
        self.assertEqual(heading, "### GATE 2 for this version: FAIL (disclosed, not re-run)")
        self.assertEqual(body.count("regression benches `[PHASE 2: results and link]`."), 1)
        body = body.replace("regression benches `[PHASE 2: results and link]`.", GATE2_RESULTS)   # T-13
        readme = read("README.md")
        sec = section(readme, heading[4:])
        self.assertTrue(flat(sec).startswith(flat(body)), "the README's GATE 2 section is not §13.1's text")

    def test_product_description_is_the_design_text(self):
        block = self.design_block("13.3 製品説明（Polar の製品ページ・Action の README の冒頭。C7 に合わせる）", "text")
        want = flat(block).replace("<README link>",
                                   "[GATE 2 for this version](#gate-2-for-this-version-fail-disclosed-not-re-run)")
        readme = read("README.md")
        intro = readme.split("\n## ", 1)[0]
        body = intro[intro.index("IsoCheck checks the agent-sandbox"):]
        self.assertTrue(flat(body).startswith(want))


class LicenceTexts(unittest.TestCase):
    def test_free_licence_has_the_nine_sections(self):
        eula = read("EULA.md")
        heads = re.findall(r"^## ([0-9]+)\. (.+)$", eula, re.M)
        self.assertEqual([int(n) for n, _ in heads], list(range(1, 10)))
        s1 = flat(section(eula, "1. What this licence is for"))
        for p in ("`vendor/isocheck/`", "`vendor/snapshots/`", "`vendor/yaml/`", "`THIRD_PARTY.md`"):
            self.assertIn(p, s1)
        s2 = flat(section(eula, "2. What you may do"))
        self.assertIn("**Commercial use is included.**", s2)
        self.assertIn("**You may gate on the free tier's output.**", s2)
        s3 = section(eula, "3. What you may not do").lower()
        self.assertNotIn("gate", s3)          # unlike the earlier products, gating on free output is not forbidden
        self.assertNotIn("gating", s3)
        s6 = flat(section(eula, "6. No warranty; limitation of liability"))
        for p in ("not an observation of a running sandbox", "failed its sealed GATE 2 (holdout v5: FAIL)",
                  "fixed in version 1.1.0", "GATE 2 was not run again"):
            self.assertIn(p, s6)
        self.assertEqual(flat(section(eula, "8. GitHub Marketplace")), "The Action is listed on GitHub Marketplace.")
        self.assertIn("this licence grants nothing in it.", flat(section(eula, "4. Ownership")))

    def test_paid_terms_have_the_ten_outline_items(self):
        terms = read("LICENSE-PAID-TERMS.md")
        for n in range(1, 11):
            self.assertEqual(terms.count("(outline item %d)" % n), 1, n)
        t = flat(terms)
        for p in ("**the bundled detector 1.1.x with the snapshot set** (captured 2026-11-18)",
                  "From `analyzed_at` 2027-03-19", "**The GATE 2 record of this detector is FAIL (v5).**",
                  "**fixed in version 1.1.0**", "**GATE 2 was not run again**", "Within **14 days** of purchase",
                  "**one GitHub account**", "**12 months**", "**The licence does not renew automatically**",
                  "Docker Compose, Dockerfile and devcontainer.json", "only on repositories of the account"):
            self.assertIn(p, t)

    def test_free_licence_text_is_not_taken_from_earlier_products(self):
        """No run of 12 words (outside the capitalised disclaimers) is shared with the RepoGrant or FlagParity
        EULA."""
        # §8 states a fact, not a licence term, in the same six words as RepoGrant's EULA §8 (the public main's
        # aba7af4, 2026-12-11, made outside this repository; this test skips there). That one sentence is left out.
        fact = "The Action is listed on GitHub Marketplace."

        def grams(text):
            paras = [p for p in re.split(r"\n\s*\n", text) if sum(c.isupper() for c in p) < 0.5 * max(
                1, sum(c.isalpha() for c in p)) and p.strip() != fact]
            words = re.findall(r"[a-z0-9']+", " ".join(paras).lower())
            return {tuple(words[i:i + 12]) for i in range(len(words) - 11)}
        ours = grams(read("EULA.md"))
        checked = 0
        for p in EARLIER_EULAS:
            if os.path.isfile(p):
                checked += 1
                with open(p, encoding="utf-8") as fh:
                    shared = ours & grams(fh.read())
                self.assertEqual(shared, set(), (p, sorted(" ".join(g) for g in shared)[:3]))
        if not checked:
            self.skipTest("the earlier products' EULA files are not next to this repository")


if __name__ == "__main__":
    unittest.main()
