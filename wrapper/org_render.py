"""Step ④ render for the paid `mode: org` (BUSINESS-PHASE1-DESIGN.md §5.2 "diff・集約の要約", §7; T-7).

The job summary leads with the targets that have an S3 FINDING (the headline class, §7): the first LIST_LIMIT (20)
in document order (repositories by name, targets in run order) and how many more there are. Then the result and
the gate, the rollup (class counts, repositories with a FINDING, composition regressions, bound snapshots), one row
per scanned repository, the repositories not scanned and why, and the targets without a verdict.

Annotations: one warning per repository not scanned for a reason the customer should look at (not-a-directory,
unreadable, outside-workspace, absolute-path) and per target without a verdict; one error / warning per gate line
(error only when `fail-on: finding` fails on it). No annotation per finding: the files are in other repositories,
not in this one's checkout (an annotation needs a path of this repository).

Everything here is a function of the run record (the org document and the gate): no clock, no network, no licence
key. Customer text goes through gh.md / gh.command's escaping.
"""
from . import gh, render
from .org import LIST_LIMIT, SKIP_REASONS, s3_findings
from .render import CLASSES

LOUD_SKIPS = ("not-a-directory", "unreadable", "outside-workspace", "absolute-path")


def _first_fact(run, repo, target):
    for t in run.get("org_targets") or []:
        if t.get("repo") == repo and t["name"] == target and t.get("verdict"):
            for f in t["verdict"].get("findings") or []:
                if isinstance(f, dict) and f.get("class") == "S3":
                    facts = f.get("facts") or []
                    return str(facts[0]) if facts else None
    return None


def s3_lines(run, doc):
    hits = s3_findings(doc)
    if not hits:
        return ["No target has an S3 FINDING (egress open while isolation is claimed)."]
    out = ["**S3 FINDING — egress open while isolation is claimed: %d target%s in %d repositor%s.**"
           % (len(hits), "" if len(hits) == 1 else "s", len({r for r, _t in hits}),
              "y" if len({r for r, _t in hits}) == 1 else "ies"), ""]
    for repo, target in hits[:LIST_LIMIT]:
        fact = _first_fact(run, repo, target)
        out.append("- %s / %s%s" % (gh.md(repo), gh.md(target), " — %s" % gh.md(fact) if fact else ""))
    if len(hits) > LIST_LIMIT:
        out.append("- … and %d more (see isocheck-org.json)" % (len(hits) - LIST_LIMIT))
    return out


def _result_line(run):
    code, g = run["exit"], run.get("gate")
    why = {0: "pass" if (run.get("fail_on") == "finding") else "report only",
           1: "a target has a FINDING at or above fail-severity", 2: "input error or invalid configuration",
           3: "INDETERMINATE only (indeterminate: fail)"}.get(code, str(code))
    if g is None:
        return "**Result: exit %d** (%s). The organisation scan could not be evaluated." % (code, why)
    return "**Result: exit %d** (%s). Gate `fail-on: %s` → **%s**." % (code, why, run.get("fail_on"), g["result"])


def summary(run):
    lines = ["## IsoCheck — organisation scan (%s tier)" % run["tier"], ""]
    lines.extend(render.licence_band(run))
    lines.append("")
    if run.get("manifest_problems"):
        lines.append("**The bundled files do not match vendor/MANIFEST.json; the detector was not run (exit 2).**")
        for p in run["manifest_problems"][:20]:
            lines.append("- %s" % gh.md(p))
        return "\n".join(lines) + "\n"
    if run.get("config_errors"):
        lines.append("**Invalid input; nothing was scanned (exit 2).**")
        for p in run["config_errors"]:
            lines.append("- %s" % gh.md(p))
        return "\n".join(lines) + "\n"
    doc = run.get("org")
    if doc is not None:   # §7: the S3 list leads the summary
        lines.extend(s3_lines(run, doc))
        lines.append("")
    lines.append("analyzed_at %s (every repository) · fail-severity %s · indeterminate %s · targets from %s · "
                 "max-repos %s" % (run["analyzed_at"], run["fail_severity"], run["indeterminate"],
                                   "the `targets` input" if run["selection"] == "targets" else "discovery",
                                   run.get("max_repos")))
    lines.append("")
    lines.append(_result_line(run))
    g = run.get("gate")
    if g:
        for title, items in (("Fails the gate", g["fails"]), ("Would fail with `fail-on: finding`" if
                                                               run.get("fail_on") == "none" else
                                                               "Warnings (do not fail)", g["warnings"])):
            if items:
                lines += ["", "%s:" % title]
                lines += ["- %s" % gh.md(x) for x in items[:50]]
                if len(items) > 50:
                    lines.append("- … and %d more" % (len(items) - 50))
    if doc is None:
        lines.extend(render.licence_notes(run))
        return "\n".join(lines) + "\n"
    ru = doc["rollup"]
    lines += ["", "repositories scanned %d · not scanned %d · targets %d (input error %d, no verdict %d) · "
                  "composition regressions %d" % (ru["repos_scanned"], ru["repos_skipped"], ru["targets"],
                                                  ru["targets_input_error"], ru["targets_no_verdict"],
                                                  ru["composition_regressions"])]
    lines += ["", "| class | | PASS | INDETERMINATE | FINDING | NOT_APPLICABLE | repositories with a FINDING |",
              "|---|---|---|---|---|---|---|"]
    for c in CLASSES:
        cc = ru["class_counts"][c]
        lines.append("| %s | %s | %d | %d | %d | %d | %d |" % (c, render.CLASS_TITLE[c], cc["PASS"],
                                                              cc["INDETERMINATE"], cc["FINDING"],
                                                              cc["NOT_APPLICABLE"], ru["repos_with_finding"][c]))
    sb = {k: v for k, v in ru["snapshot_bound_targets"].items() if k != "stale"}
    if sb or ru["snapshot_bound_targets"]["stale"]:
        lines += ["", "Targets bound to a vendor snapshot: %s; stale: %d." % (
            ", ".join("%s %d" % (gh.md(k), sb[k]) for k in sorted(sb)) or "none",
            ru["snapshot_bound_targets"]["stale"])]
    if doc["repos"]:
        lines += ["", "| repository | targets | S1 | S2 | S3 | S4 | S5 | worst detector exit |",
                  "|---|---|---|---|---|---|---|---|"]
        for r in doc["repos"]:
            per = []
            for c in CLASSES:
                n = sum(1 for t in r["targets"] if (t.get("class_verdicts") or {}).get(c) == "FINDING")
                per.append("**%d FINDING**" % n if n else "—")
            lines.append("| %s | %d | %s | %s |" % (gh.md(r["name"]), len(r["targets"]), " | ".join(per),
                                                     "—" if r["worst_exit_code"] is None else r["worst_exit_code"]))
    else:
        lines += ["", "**No repository was scanned.**"]
    if doc["skipped"]:
        lines += ["", "Not scanned (%d):" % len(doc["skipped"])]
        for s in doc["skipped"][:100]:
            extra = " (same as %s)" % gh.md(s["duplicate_of"]) if s.get("duplicate_of") not in (None, s["name"]) \
                else ""
            lines.append("- %s: %s — %s%s" % (gh.md(s["name"]), s["reason"], SKIP_REASONS[s["reason"]], extra))
        if len(doc["skipped"]) > 100:
            lines.append("- … and %d more (see isocheck-org.json)" % (len(doc["skipped"]) - 100))
    over = [(r["name"], s) for r in doc["repos"] for s in r["skipped_targets"]]
    if over:
        lines += ["", "Targets not scanned inside a repository:"]
        for name, s in over[:50]:
            lines.append("- %s / %s: %s" % (gh.md(name), gh.md(s["name"]), s["reason"]))
    errs = [(r["name"], t) for r in doc["repos"] for t in r["targets"] if t.get("error")]
    if errs:
        lines += ["", "Targets without a verdict:"]
        msgs = {(t.get("repo"), t["name"]): t["result"].get("message") for t in run.get("org_targets") or []}
        for name, t in errs:
            lines.append("- %s / %s: %s%s" % (gh.md(name), gh.md(t["name"]), t["error"],
                                              (" — %s" % gh.md(msgs[(name, t["name"])]))
                                              if msgs.get((name, t["name"])) else ""))
    if run.get("internal_errors"):
        lines += ["", "Internal errors of the wrapper (`on-error: %s`):" % run["on_error"]]
        for e in run["internal_errors"]:
            lines.append("- %s" % gh.md(e))
    lines.extend(render.licence_notes(run))
    return "\n".join(lines) + "\n"


def annotations(run):
    out = []
    doc, g = run.get("org"), run.get("gate")
    if not doc:
        return out
    for s in doc["skipped"]:
        if s["reason"] in LOUD_SKIPS:
            out.append(("warning", "repository %s not scanned: %s" % (s["name"], SKIP_REASONS[s["reason"]]),
                        {"title": "IsoCheck org"}))
    if g:
        fails = set(g["fails"])
        for line in g["fails"] + g["warnings"]:
            out.append(("error" if line in fails else "warning", line, {"title": "IsoCheck org"}))
    return out


def emit_annotations(run):
    for level, message, props in annotations(run):
        gh.command(level, message, **props)
