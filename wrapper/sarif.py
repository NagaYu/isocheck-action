"""SARIF 2.1.0 (paid; BUSINESS-PHASE1-DESIGN.md §8.1; T-3). A pure conversion of verdict JSON documents.

Not wired into `scan` yet (T-5 does that once licence verification exists): build() takes the targets that a scan
produced and returns the document; nothing here reads the environment, the clock or a licence.

  rules    one per class, IC-S1 .. IC-S5, always all five in that order. shortDescription = the detector's class
           title (render.CLASS_TITLE = isocheck.severity.CLASS_TITLE); fullDescription = the "What it finds"
           column of the class table of the published README (NagaYu/isocheck 1d574d2, README.md blob
           a10a77a73bd577540f04fefef9754ba8ee7faa31, lines 134-138), with the Markdown code marks removed.
           defaultConfiguration.level follows the class severity by the table below.
  results  one per entry of a verdict's `findings` whose verdict is FINDING or INDETERMINATE, in target order, then
           the detector's order (S1 .. S5). `level`: FINDING Critical / High -> error, Medium -> warning,
           Low -> note; INDETERMINATE -> note. Never from a gate setting (I-3): build() takes no setting.
  location wrapper.location.locate (the T-2 annotations' reading of the four `provenance` shapes): the winning
           source's file; the line is the first line containing the locator's last key (§8.1, a deterministic
           estimate), read only when the file's sha256 is the one the verdict records. The method actually used
           is recorded per result in `properties.location_method` ("locator-key-search" when the key was found;
           "locator-line" for a Dockerfile line locator; "fallback-line-1" / "fallback-target-file" otherwise).
           `run.properties.location_method` is "locator-key-search", the method of §8.1.
  related  composition_regression: one relatedLocation for `isolated_by` (the file that had isolated the field),
           its line found the same way with the primary locator's key; when that key is not in the file, the
           location carries the file only (no region) and says so in its properties.
  fingerprint  partialFingerprints {"isocheckFinding/v1": sha256 of the JSON array [target name, class, sorted
           distinct facts]} (§8.1; facts as a set, as the diff pairs them, §6.3). A target has at most one finding
           per class and target names are unique in a run, so no two results of a run share a fingerprint.
  baseline `baselineState` (diff only, T-6; §8.1): build(..., baseline=...) gives each head result
           "new" (the base has no FINDING / INDETERMINATE of that class in that target, or no such target),
           "unchanged" (same fingerprint, verdict and severity) or "updated" (otherwise). A target whose base side
           has no verdict gets no baselineState (nothing to compare with). `absent` results are not written: RG P-4
           (how code scanning shows them) is still open, and §8.1 follows it. Without `baseline` (mode scan) the
           document is the T-3 one, byte for byte.
  not here Targets without a verdict (input error, internal error) produce no result; they are listed in
           run.properties.targets with "verdict": false.

Determinism: the bytes are a function of the verdict documents, the target names and files, the tree's path in
the workspace and the judged files' bytes (for lines only, bound by the verdicts' sha256). No time, no absolute
path, no host name; JSON with sorted keys, two-space indent, UTF-8, one trailing newline.
"""
import hashlib
import json
from urllib.parse import quote

from . import location
from .render import CLASS_TITLE, CLASSES

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
FILE_NAME = "isocheck.sarif"
FINGERPRINT_KEY = "isocheckFinding/v1"
LOCATION_METHOD = "locator-key-search"
LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
# = isocheck.severity.CLASS_SEVERITY of the vendored detector (a test checks that they agree)
CLASS_SEVERITY = {"S1": "High", "S2": "High", "S3": "High", "S4": "Medium", "S5": "Critical"}
RULE_NAME = {
    "S1": "MetadataEndpointReachability",
    "S2": "EnvSecretLeakage",
    "S3": "EgressDefaultPosture",
    "S4": "InterSessionPersistence",
    "S5": "PrivilegedDefaults",
}
# published README, class table, "What it finds" (see the module docstring); code marks removed
RULE_FULL = {
    "S1": "Metadata-endpoint reachability (host networking; self-hosted only)",
    "S2": "Env-secret leakage into the session",
    "S3": "Egress default posture (fires only on an isolation claim)",
    "S4": "Inter-session persistence",
    "S5": "Privileged defaults (privileged, dangerous caps, docker socket, root, seccomp/apparmor:unconfined, "
          "no-new-privileges:false)",
}


def rule_id(cls):
    return "IC-" + cls


def level(finding):
    if finding.get("verdict") == "INDETERMINATE":
        return "note"
    return LEVEL.get(finding.get("severity"), "note")


def fingerprint(target_name, finding):
    facts = sorted({str(x) for x in finding.get("facts") or []})
    key = json.dumps([target_name, finding.get("class"), facts], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def rules():
    out = []
    for c in CLASSES:
        out.append({"id": rule_id(c), "name": RULE_NAME[c],
                    "shortDescription": {"text": "%s: %s" % (c, CLASS_TITLE[c])},
                    "fullDescription": {"text": RULE_FULL[c]},
                    "defaultConfiguration": {"level": LEVEL[CLASS_SEVERITY[c]]},
                    "properties": {"isocheck_class": c, "severity": CLASS_SEVERITY[c], "tags": ["security"]}})
    return out


def _uri(tree_rel, rel):
    return quote(((tree_rel + "/") if tree_rel else "") + rel, safe="/")


def message(target_name, f):
    head = "%s: %s %s (%s) - %s" % (target_name, f.get("class"), f.get("verdict"), f.get("severity"),
                                    CLASS_TITLE.get(f.get("class"), ""))
    parts = [str(x) for x in f.get("facts") or []]
    cr = f.get("composition_regression")
    if cr:
        parts.append("composition regression on %s: isolated by %s, weakened by %s"
                     % (cr.get("field"), cr.get("isolated_by"), cr.get("weakened_by")))
    if f.get("note"):
        parts.append("note: %s" % f["note"])
    return head + (". " + "; ".join(parts) if parts else "")


def _related_isolated_by(tree, tree_rel, verdict, f, cr):
    rel = location.norm(cr.get("isolated_by"))
    if rel is None:
        return None
    _src, locator = location.primary(f.get("provenance"))
    key = location.locator_key(locator, _src)
    line = None
    if tree is not None and key is not None and key[0] == "key":
        text = location._text(tree, rel, location.recorded_sha(verdict, rel))
        if text is not None:
            for n, ln in enumerate(text.split("\n"), 1):
                if key[1] in ln:
                    line = n
                    break
    phys = {"artifactLocation": {"uri": _uri(tree_rel, rel)}}
    if line is not None:
        phys["region"] = {"startLine": line}
    return {"id": 1, "physicalLocation": phys,
            "message": {"text": "%s isolated by this file (weakened by %s)" % (cr.get("field"), cr.get("weakened_by"))},
            "properties": {"role": "isolated_by",
                           "location_method": LOCATION_METHOD if line is not None else "file-only"}}


def result(target, f, tree, tree_rel):
    v = target["verdict"]
    cls = f.get("class")
    props = {"target": target["name"], "isocheck_class": cls, "verdict": f.get("verdict"),
             "severity": f.get("severity"), "facts": list(f.get("facts") or [])}
    if f.get("note"):
        props["note"] = f["note"]
    r = {"ruleId": rule_id(cls), "level": level(f), "message": {"text": message(target["name"], f)},
         "partialFingerprints": {FINGERPRINT_KEY: fingerprint(target["name"], f)}}
    if cls in CLASSES:
        r["ruleIndex"] = CLASSES.index(cls)
    rel, line, method = (location.locate(tree, v, f, target["files"]) if tree is not None
                         else _locate_without_tree(f, target["files"]))
    if rel is not None:
        r["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": _uri(tree_rel, rel)},
                                                "region": {"startLine": line}}}]
    props["location_method"] = method
    cr = f.get("composition_regression")
    if cr:
        props["composition_regression"] = cr
        rl = _related_isolated_by(tree, tree_rel, v, f, cr)
        if rl is not None:
            r["relatedLocations"] = [rl]
    r["properties"] = props
    return r


def _locate_without_tree(f, files):
    """No tree to read: the file as locate() picks it, line 1 (fallback-line-1)."""
    src, _loc = location.primary(f.get("provenance"))
    rel = location.norm(src)
    if rel is None:
        rel = location.norm(files[0]) if files else None
        return (rel, 1, "fallback-target-file") if rel else (None, None, "no-file")
    return rel, 1, "fallback-line-1"


def baseline_state(base, target_name, f):
    """base: {target name: {"verdict": dict or None}} (a missing name: the target is not in the base tree)."""
    b = base.get(target_name)
    if b is None:
        return "new"
    bv = b.get("verdict")
    if not bv:
        return None
    bf = next((x for x in bv.get("findings") or [] if x.get("class") == f.get("class")
               and x.get("verdict") in ("FINDING", "INDETERMINATE")), None)
    if bf is None:
        return "new"
    same = (fingerprint(target_name, bf) == fingerprint(target_name, f) and bf.get("verdict") == f.get("verdict")
            and bf.get("severity") == f.get("severity"))
    return "unchanged" if same else "updated"


def build(targets, tree=None, tree_rel="", baseline=None):
    """targets: [{"name", "files", "verdict" (dict or None)}] in run order (the run record's targets fit).
    tree: the absolute path the detector ran in (for line numbers only) or None; tree_rel: that tree's path
    relative to the workspace ("" at the root), prefixed to every URI. baseline (diff, T-6): see baseline_state."""
    results, listed, versions = [], [], set()
    for t in targets:
        v = t.get("verdict")
        if not v:
            listed.append({"name": t["name"], "files": list(t["files"]), "verdict": False})
            continue
        versions.add(str(v.get("isocheck_version", "")))
        listed.append({"name": t["name"], "files": list(t["files"]), "verdict": True,
                       "overall": v.get("overall"), "exit_code": v.get("exit_code"),
                       "class_verdicts": v.get("class_verdicts") or {}})
        for f in v.get("findings") or []:
            if f.get("verdict") in ("FINDING", "INDETERMINATE"):
                r = result(t, f, tree, tree_rel or "")
                if baseline is not None:
                    st = baseline_state(baseline, t["name"], f)
                    if st is not None:
                        r["baselineState"] = st
                results.append(r)
    driver = {"name": "IsoCheck", "rules": rules()}
    if versions:
        driver["version"] = ",".join(sorted(versions))
    ats = sorted({str(t["verdict"].get("analyzed_at")) for t in targets if t.get("verdict")})
    run_props = {"location_method": LOCATION_METHOD, "targets": listed}
    if ats:
        run_props["analyzed_at"] = ",".join(ats)
    if baseline is not None:
        run_props["baseline"] = "diff base tree; absent results are not written (RG P-4 open)"
    return {"$schema": SCHEMA_URI, "version": "2.1.0",
            "runs": [{"tool": {"driver": driver}, "results": results, "properties": run_props}]}


def dumps(doc):
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render(targets, tree=None, tree_rel="", baseline=None):
    """The SARIF file's bytes."""
    return dumps(build(targets, tree, tree_rel, baseline)).encode("utf-8")
