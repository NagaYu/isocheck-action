"""Step ④ render for the paid `mode: diff` (BUSINESS-PHASE1-DESIGN.md §5.2 "diff・集約の要約", §6.4, §6.6; T-6).

The job summary leads with what a reviewer must see first (§6.3, §6.4):
  1. every claim-withdrawn (S3 looked better only because an isolation claim was removed while egress stayed as
     open as it was) and every claim-added (a class, today S4, looked better only because a claim was added while
     nothing of that class was tightened), then
  2. one headline line per target that regressed or loosened, in the form of §6.4's example: the first loosening
     (field, base -> head, file and locator when the verdict names them), the class changes, and how many other
     loosenings there are;
then the gate's result and reasons, a table of class changes per target, the posture changes (loosening,
tightening, changed without a direction), the target files added / removed, and the context (claims, snapshots,
unresolved references). The head scan's per-target sections (render._target_section) follow, then the base's
input errors.

Annotations: one per gate reason (error) and per warning (warning) of the diff gate, placed on the file a loosening
names when the verdict says which (the line by the locator's key, as wrapper.location does for findings).

Everything here is a function of the run record (the two sides' verdicts, the diff document, the gate): no clock,
no network, no licence key. Customer text goes through gh.md / gh.command's escaping.
"""
from . import gh, location, render
from .render import CLASSES, CLASS_TITLE

LIST_LIMIT = 20   # entries listed per section of one target; the rest are counted (RG LIST_LIMIT)


def _v(x):
    if x is None:
        return "—"
    if isinstance(x, dict):
        return ", ".join("%s=%s" % (k, x[k]) for k in sorted(x) if x[k] is not None) or "{}"
    return str(x).lower() if isinstance(x, bool) else str(x)


def _where(e):
    src, loc = e.get("source"), e.get("locator")
    if not src and not loc:
        return ""
    if src and loc:
        return " (%s, %s)" % (gh.md(src), gh.md(loc))
    return " (%s)" % gh.md(src or loc)


def _entry_line(e):
    graded = "" if e.get("graded", True) else " — not graded by the head's S5 (in-container firewall exemption)"
    # the field names are the diff's own constants (letters, digits, '.', '_'): safe inside a code span
    return "`%s` %s → %s%s — %s%s" % (e["field"], gh.md(_v(e["base"])), gh.md(_v(e["head"])), _where(e),
                                    gh.md(e["reason"]), graded)


def claim_lines(doc):
    out = []
    for t in doc["targets"]:
        for c in t["classes"]:
            if c["change"] == "claim-withdrawn":
                claims = "; ".join("\"%s\"" % gh.md(x) for x in c.get("withdrawn_claims") or [])
                out.append("> [!WARNING]")
                out.append("> **Claim withdrawn in %s:** S3 %s → %s only because the isolation claim %s was removed; "
                           "egress did not become more isolated. This is not an improvement."
                           % (gh.md(t["name"]), gh.md(c["base"]), gh.md(c["head"]), claims or "(see context)"))
            elif c["change"] == "claim-added":
                claims = "; ".join("\"%s\"" % gh.md(x) for x in c.get("added_claims") or [])
                out.append("> [!WARNING]")
                out.append("> **Claim added in %s:** %s %s → %s only because the claim %s was added; nothing of %s "
                           "was tightened. This is not an improvement."
                           % (gh.md(t["name"]), c["class"], gh.md(c["base"]), gh.md(c["head"]),
                              claims or "(see context)", c["class"]))
    return out


def headline(t):
    regs = [c for c in t["classes"] if c["change"] == "regression"]
    if not regs and not t["loosening"]:
        return None
    parts = []
    if t["loosening"]:
        parts.append("loosened %s" % _entry_line(t["loosening"][0]))
    if regs:
        parts.append("; ".join("%s %s → %s" % (c["class"], gh.md(_v(c["base"]) if c["base"] else "(no target)"),
                                               gh.md(_v(c["head"]))) for c in regs))
    more = len(t["loosening"]) - 1
    if more > 0:
        parts.append("%d other loosening%s" % (more, "" if more == 1 else "s"))
    status = {"target-added": " (new target)", "target-removed": " (target removed)"}.get(t["status"], "")
    return "This pull request %s%s: %s." % ("changed **%s**" % gh.md(t["name"]), status, ". ".join(parts))


def _target_block(t):
    lines = ["", "### %s — %s" % (gh.md(t["name"]), t["status"]), ""]
    b, h = t.get("base"), t.get("head")
    lines.append("base: %s · head: %s" % (
        ("files %s, overall %s" % (", ".join(gh.md(f) for f in b["files"]), gh.md(_v(b["overall"])))
         if b else "not in the base tree"),
        ("files %s, overall %s" % (", ".join(gh.md(f) for f in h["files"]), gh.md(_v(h["overall"])))
         if h else "not in the head tree")))
    fc = t["files_change"]
    if fc["added"] or fc["removed"]:
        lines.append("")
        lines.append("Target files: added %s; removed %s." % (", ".join(gh.md(f) for f in fc["added"]) or "none",
                                                             ", ".join(gh.md(f) for f in fc["removed"]) or "none"))
    if t["classes"]:
        lines += ["", "| class | | base | head | change |", "|---|---|---|---|---|"]
        for c in t["classes"]:
            lines.append("| %s | %s | %s | %s | **%s** |" % (c["class"], CLASS_TITLE[c["class"]], gh.md(_v(c["base"])),
                                                             gh.md(_v(c["head"])), c["change"]))
    for key, title in (("loosening", "Loosening"), ("tightening", "Tightening"),
                       ("changed_unordered", "Changed, no isolation direction")):
        items = t[key]
        if not items:
            continue
        lines += ["", "%s (%d):" % (title, len(items))]
        for e in items[:LIST_LIMIT]:
            lines.append("- %s" % _entry_line(e))
        if len(items) > LIST_LIMIT:
            lines.append("- … and %d more (see isocheck-diff.json)" % (len(items) - LIST_LIMIT))
    f = t["findings"]
    if f["added"] or f["removed"] or f["changed"]:
        lines += ["", "Findings: added %s; removed %s; changed %s." % (
            ", ".join(x["class"] + (" (composition regression)" if x.get("regression_attached") else "")
                      for x in f["added"]) or "none",
            ", ".join(x["class"] for x in f["removed"]) or "none",
            ", ".join(x["class"] + (" (composition regression attached)" if x.get("regression_attached") else "")
                      for x in f["changed"]) or "none")]
    ctx = t["context"]
    bits = []
    if ctx["claims"]["added"] or ctx["claims"]["removed"]:
        bits.append("claims +%d / −%d" % (len(ctx["claims"]["added"]), len(ctx["claims"]["removed"])))
    if ctx["unresolved"]["added"] or ctx["unresolved"]["removed"]:
        bits.append("unresolved references +%d / −%d" % (len(ctx["unresolved"]["added"]),
                                                          len(ctx["unresolved"]["removed"])))
    s = ctx["sources"]
    if s["added"] or s["removed"] or s["modified"]:
        bits.append("layers added %s, removed %s, modified %s" % (
            ", ".join(gh.md(x) for x in s["added"]) or "none", ", ".join(gh.md(x) for x in s["removed"]) or "none",
            ", ".join(gh.md(x) for x in s["modified"]) or "none"))
    snaps = ctx["snapshots"]
    if snaps["base"] != snaps["head"] and snaps["base"] is not None and snaps["head"] is not None:
        bits.append("bound snapshots changed: %s → %s" % (
            ", ".join(gh.md(x.get("snapshot_id")) for x in snaps["base"]) or "none",
            ", ".join(gh.md(x.get("snapshot_id")) for x in snaps["head"]) or "none"))
    if bits:
        lines += ["", "Context: %s." % "; ".join(bits)]
    return lines


def _result_line(run):
    code, g = run["exit"], run.get("gate")
    why = {0: "pass", 1: "the diff gate was hit", 2: "input error or invalid configuration"}.get(code, str(code))
    if g is None:
        return "**Result: exit %d** (%s). The diff could not be evaluated." % (code, why)
    extra = "".join(" + `%s: true`" % k.replace("_", "-") for k in ("fail_on_claim_withdrawn", "fail_on_claim_added")
                    if run.get(k) == "true")
    return "**Result: exit %d** (%s). Gate `fail-on: %s`%s → **%s**." % (code, why, run.get("fail_on"), extra,
                                                                         g["result"])


def summary(run):
    lines = ["## IsoCheck — diff (%s tier)" % run["tier"], ""]
    lines.extend(render.licence_band(run))
    lines.append("")
    if run.get("manifest_problems"):
        lines.append("**The bundled files do not match vendor/MANIFEST.json; the detector was not run (exit 2).**")
        for p in run["manifest_problems"][:20]:
            lines.append("- %s" % gh.md(p))
        return "\n".join(lines) + "\n"
    if run.get("config_errors"):
        lines.append("**Invalid input; nothing was compared (exit 2).**")
        for p in run["config_errors"]:
            lines.append("- %s" % gh.md(p))
        return "\n".join(lines) + "\n"
    doc = run.get("diff")
    base = run.get("base") or {}
    cl = claim_lines(doc) if doc is not None else []
    if cl:   # §6.3: claim-withdrawn (and its mirror, claim-added) leads the summary
        lines.extend(cl)
        lines.append("")
    lines.append("analyzed_at %s (base and head) · fail-severity %s · indeterminate %s · base %s · head %s · targets "
                 "from %s" % (run["analyzed_at"], run["fail_severity"], run["indeterminate"],
                              gh.md(base.get("tree_rel") or ".") if base.get("tree_rel") is not None else "(outside)",
                              gh.md(run.get("tree_rel") or ".") if run.get("tree_rel") is not None else "(outside)",
                              "the `targets` input" if run["selection"] == "targets" else "discovery"))
    lines.append("")
    if doc is not None:
        heads = [h for h in (headline(t) for t in doc["targets"]) if h]
        for h in heads:
            lines.append(h)
            lines.append("")
        if not heads and not cl:
            lines.append("No class regressed and nothing was loosened.")
            lines.append("")
    lines.append(_result_line(run))
    g = run.get("gate")
    if g:
        for title, items in (("Fails the gate", g["fails"]), ("Warnings (do not fail)", g["warnings"])):
            if items:
                lines += ["", "%s:" % title]
                lines += ["- %s" % gh.md(x) for x in items[:50]]
                if len(items) > 50:
                    lines.append("- … and %d more" % (len(items) - 50))
    if doc is not None:
        s = doc["summary"]
        lines += ["", "regressions %d (new INDETERMINATE %d) · loosening %d · claim-withdrawn %d · claim-added %d · "
                      "targets added %d, removed %d" % (s["regression_count"], s["indeterminate_new_count"],
                                                        s["loosening_count"], s["claim_withdrawn_count"],
                                                        s["claim_added_count"], s["targets_added"],
                                                        s["targets_removed"])]
        for t in doc["targets"]:
            lines.extend(_target_block(t))
    if not run["targets"] and not base.get("targets"):
        lines += ["", "**No target was found in either tree.**"]
    for side, label in ((base, "base"), (run, "head")):
        if side.get("skipped"):
            lines += ["", "Not scanned (%s):" % label]
            for sk in side["skipped"]:
                lines.append("- %s (%s): %s" % (gh.md(sk["name"]), ", ".join(gh.md(f) for f in sk["files"]),
                                                gh.md(sk["detail"])))
    errs = [t for t in base.get("targets") or [] if not t.get("verdict")]
    if errs:
        lines += ["", "Base targets without a verdict (not counted by the gate unless `on-error: fail`):"]
        for t in errs:
            lines.append("- %s: %s" % (gh.md(t["name"]), gh.md(t["result"].get("message") or t["result"]["kind"])))
    herrs = [t for t in run["targets"] if not t.get("verdict")]
    if herrs:
        lines += ["", "Head targets without a verdict:"]
        for t in herrs:
            lines.append("- %s: %s" % (gh.md(t["name"]), gh.md(t["result"].get("message") or t["result"]["kind"])))
    if run["targets"]:
        lines += ["", "## Head scan (the verdicts the diff was made from)"]
        for t in run["targets"]:
            if t.get("verdict"):
                lines.extend(render._target_section(t, run))
    if run.get("internal_errors"):
        lines += ["", "Internal errors of the wrapper (`on-error: %s`):" % run["on_error"]]
        for e in run["internal_errors"]:
            lines.append("- %s" % gh.md(e))
    lines.extend(render.licence_notes(run))
    return "\n".join(lines) + "\n"


def _place(run, t_name, e):
    """(file relative to the workspace, line) for a loosening, or (None, None)."""
    rel = location.norm(e.get("source"))
    if rel is None:
        return None, None
    side = run if e.get("side") != "base" else run["base"]
    t = next((x for x in side["targets"] if x["name"] == t_name and x.get("verdict")), None)
    line = 1
    if t is not None:
        text = location._text(side["tree"], rel, location.recorded_sha(t["verdict"], rel))
        key = location.locator_key(e.get("locator"), e.get("source"))
        if text is not None and key is not None:
            ls = text.split("\n")
            if key[0] == "line" and 1 <= key[1] <= len(ls):
                line = key[1]
            elif key[0] == "key":
                line = next((n for n, l in enumerate(ls, 1) if key[1] in l), 1)
    tr = side.get("tree_rel")
    if tr is None:
        return None, None
    return ((tr + "/" + rel) if tr else rel), line


def annotations(run):
    out = []
    doc, g = run.get("diff"), run.get("gate")
    if not doc or not g:
        return out
    fails = set(g["fails"])
    for t in doc["targets"]:
        for c in t["classes"]:
            line = "%s: %s %s -> %s (%s)" % (t["name"], c["class"], c["base"], c["head"], c["change"])
            if c["change"] == "improvement":
                continue
            lvl = "error" if line in fails else "warning"
            out.append((lvl, "%s %s: %s -> %s (%s)" % (c["class"], CLASS_TITLE[c["class"]], _v(c["base"]),
                                                        _v(c["head"]), c["change"]),
                        {"title": "IsoCheck diff - %s" % t["name"]}))
        for e in t["loosening"]:
            key = "%s: loosening %s (%s)%s" % (t["name"], e["field"], e["reason"], "" if e.get("graded", True)
                                               else " [not graded by the head's S5]")
            props = {"title": "IsoCheck diff loosening (%s) - %s" % (e["class"], t["name"])}
            f, ln = _place(run, t["name"], e)
            if f is not None:
                props["file"], props["line"] = f, ln
            out.append(("error" if key in fails else "warning",
                        "%s: %s -> %s (%s)" % (e["field"], _v(e["base"]), _v(e["head"]), e["reason"]), props))
    return out


def emit_annotations(run):
    for level, message, props in annotations(run):
        gh.command(level, message, **props)
