"""JUnit XML (paid; BUSINESS-PHASE1-DESIGN.md §8.2; T-3). A pure conversion of verdict JSON documents.

Not wired into `scan` yet (T-5). build() takes the targets a scan produced.

  testsuites  root, name "IsoCheck", with the totals.
  testsuite   one per target, in run order; name = the target's name. Its properties: one `file` per file (in the order
              given to the detector), the verdict's overall, exit_code, fail_severity, analyzed_at and isocheck_version.
  testcase    one per class, S1 .. S5 always (classname "isocheck.<target>", name "S3 Egress default posture"):
                FINDING, severity >= fail-severity   <failure type="IC-S3"> with the facts, the composition
                                                     regression, the note and the estimated location
                FINDING, severity <  fail-severity   passes; the same text in <system-out>
                INDETERMINATE                        <skipped message="INDETERMINATE: <reason>">, the text in
                                                     <system-out>. Reason = the finding's note, else its facts.
                NOT_APPLICABLE                       <skipped message="NOT_APPLICABLE: ...">. The detector's verdict
                                                     JSON records no reason for it, so the message says so.
                PASS                                 passes; a class note (`class_notes`) goes to <system-out>
                any other verdict                    <error> naming it (a verdict this renderer does not know)
              A target without a verdict (input error, internal error) is a suite with one testcase "verdict" and
              an <error> saying which.
  fail-severity  the verdict's own `fail_severity` (the wrapper passes the gate's fail-severity to the detector,
              so it is the same value; reading it from the verdict keeps this a function of the JSON, I-3).

Determinism: no timestamp, duration, host name or absolute path. Elements and attributes in a fixed order,
two-space indent, UTF-8, one trailing newline. Characters XML 1.0 cannot carry become U+FFFD.
"""
import re
from xml.etree import ElementTree as ET

from . import location
from .render import CLASS_TITLE, CLASSES, SEVERITY_RANK

FILE_NAME = "junit.xml"
_XML_BAD = re.compile("[^\u0009\u000a\u000d -퟿-�\U00010000-\U0010ffff]")


def _x(s):
    return _XML_BAD.sub("�", str(s))


def case_name(cls):
    return "%s %s" % (cls, CLASS_TITLE.get(cls, ""))


def finding_text(f, where=None):
    lines = ["%s %s (%s)" % (f.get("class"), f.get("verdict"), f.get("severity"))]
    for fact in f.get("facts") or []:
        lines.append("  fact: %s" % fact)
    cr = f.get("composition_regression")
    if cr:
        lines.append("  composition regression on %s: isolated by %s, weakened by %s"
                     % (cr.get("field"), cr.get("isolated_by"), cr.get("weakened_by")))
    if f.get("note"):
        lines.append("  note: %s" % f["note"])
    if where:
        lines.append("  location: %s" % where)
    return "\n".join(lines)


def _where(tree, tree_rel, verdict, f, files):
    if tree is None:
        return None
    rel, line, method = location.locate(tree, verdict, f, files)
    if rel is None:
        return None
    path = ((tree_rel + "/") if tree_rel else "") + rel
    return "%s:%d (%s)" % (path, line, method)


def _reason(f):
    if f.get("note"):
        return f["note"]
    return "; ".join(str(x) for x in f.get("facts") or []) or "no reason recorded"


def plan(target, tree=None, tree_rel=""):
    """[(case name, class, outcome, message, text)] for one target with a verdict; outcome in pass / failure /
    skipped / error. Exposed for the tests."""
    v = target["verdict"]
    fail_rank = SEVERITY_RANK.get(v.get("fail_severity"), SEVERITY_RANK["High"])
    by_class = {f.get("class"): f for f in v.get("findings") or []}
    notes = v.get("class_notes") or {}
    out = []
    for c in CLASSES:
        cv = (v.get("class_verdicts") or {}).get(c)
        f = by_class.get(c)
        if cv == "FINDING" and f:
            text = finding_text(f, _where(tree, tree_rel, v, f, target["files"]))
            if SEVERITY_RANK.get(f.get("severity"), 0) >= fail_rank:
                first = (f.get("facts") or [""])[0]
                out.append((case_name(c), c, "failure",
                            "%s FINDING (%s) at or above fail-severity %s: %s"
                            % (c, f.get("severity"), v.get("fail_severity"), first), text))
            else:
                out.append((case_name(c), c, "pass", None,
                            "FINDING below fail-severity %s (not failing):\n%s" % (v.get("fail_severity"), text)))
        elif cv == "INDETERMINATE" and f:
            reason = _reason(f)   # the detector's notes often begin with "INDETERMINATE:" already
            out.append((case_name(c), c, "skipped",
                        reason if reason.startswith("INDETERMINATE") else "INDETERMINATE: %s" % reason,
                        finding_text(f, _where(tree, tree_rel, v, f, target["files"]))))
        elif cv == "NOT_APPLICABLE":
            out.append((case_name(c), c, "skipped",
                        "NOT_APPLICABLE: the detector judged this class not applicable to the target "
                        "(the verdict JSON records no further reason)", None))
        elif cv == "PASS":
            out.append((case_name(c), c, "pass", None, ("note: %s" % notes[c]) if notes.get(c) else None))
        else:
            out.append((case_name(c), c, "error", "class verdict %r is not one this renderer knows" % (cv,), None))
    return out


def build(targets, tree=None, tree_rel=""):
    """targets: [{"name", "files", "verdict" (dict or None), optional "result": {"kind", "message"}}]."""
    root = ET.Element("testsuites", {"name": "IsoCheck"})
    tot = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for t in targets:
        suite = ET.SubElement(root, "testsuite", {"name": _x(t["name"])})
        props = ET.SubElement(suite, "properties")
        for f in t["files"]:
            ET.SubElement(props, "property", {"name": "file", "value": _x(f)})
        v = t.get("verdict")
        cnt = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        if not v:
            res = t.get("result") or {}
            tc = ET.SubElement(suite, "testcase", {"classname": _x("isocheck." + t["name"]), "name": "verdict"})
            e = ET.SubElement(tc, "error", {"message": _x("no verdict: %s" % (res.get("kind") or "unknown"))})
            if res.get("message"):
                e.text = _x(res["message"])
            cnt["tests"] += 1
            cnt["errors"] += 1
        else:
            for k in ("overall", "exit_code", "fail_severity", "analyzed_at", "isocheck_version"):
                ET.SubElement(props, "property", {"name": k, "value": _x(v.get(k, ""))})
            for name, cls, outcome, msg, text in plan(t, tree, tree_rel):
                tc = ET.SubElement(suite, "testcase", {"classname": _x("isocheck." + t["name"]), "name": _x(name)})
                cnt["tests"] += 1
                if outcome == "failure":
                    e = ET.SubElement(tc, "failure", {"type": "IC-" + cls, "message": _x(msg)})
                    e.text = _x(text)
                    cnt["failures"] += 1
                    continue
                if outcome == "skipped":
                    ET.SubElement(tc, "skipped", {"message": _x(msg)})
                    cnt["skipped"] += 1
                elif outcome == "error":
                    ET.SubElement(tc, "error", {"message": _x(msg)})
                    cnt["errors"] += 1
                if text:
                    so = ET.SubElement(tc, "system-out")
                    so.text = _x(text)
        for k in ("tests", "failures", "errors", "skipped"):
            suite.set(k, str(cnt[k]))
            tot[k] += cnt[k]
    for k in ("tests", "failures", "errors", "skipped"):
        root.set(k, str(tot[k]))
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def render(targets, tree=None, tree_rel=""):
    """The JUnit file's bytes."""
    return build(targets, tree, tree_rel).encode("utf-8")
