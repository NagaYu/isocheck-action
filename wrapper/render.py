"""Step ④ render (BUSINESS-PHASE1-DESIGN.md §5.2; T-2, licence band T-5): the job summary, the annotations, the
counts.

The licence band (§5.2 "要約の帯", §9.1-§9.3) is the only part that depends on the tier and the licence state; it is
made from the licence-state document (licence.json: state, expiry, the first 8 hex digits of the key hash, the
unverified cause) and never from the key, which the scan step does not have.

Everything here is a function of the verdict JSON documents, the selection record and the settings (I-3): no
clock, no network, no licence key. The only file read is the judged file itself, for an annotation's line, and only
when its bytes still have the sha256 the verdict records (wrapper.location).

Text that comes from the customer's files (target names, paths, facts, claim text, notes) goes through gh.md in
the summary and through gh.command's escaping in the annotations.
"""
from datetime import date, timedelta

from . import gh, licence_state, location

CLASSES = ("S1", "S2", "S3", "S4", "S5")
# = isocheck.severity.CLASS_TITLE of the vendored detector (a test checks that they agree; the wrapper never
# imports the detector).
CLASS_TITLE = {
    "S1": "Metadata-endpoint reachability",
    "S2": "Env-secret leakage into the session",
    "S3": "Egress default posture",
    "S4": "Inter-session persistence",
    "S5": "Privileged defaults",
}
SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
PAID_FEATURES = ("semantic diff (`mode: diff`): did this pull request loosen the isolation posture, and in which file",
                 "organisation-wide scan (`mode: org`)")
FREE_REASON = {
    "FREE_NO_KEY": "no licence key was given (`licence-key` is empty)",
    "FREE_INVALID": "the licence key was not found, was revoked or was disabled",
    "FREE_EXPIRED": "the licence has expired",
    "FREE_UNCONFIGURED": "this build of the Action has not been set up for sale yet, so every run is free whatever "
                         "key is given, and nothing is sent to the licence service",
}
UNVERIFIED_CAUSE = {
    "no_answer": "the licence service did not answer in time (network, rate limit or a server error)",
    "action_side": "the request could not be made or the answer could not be read because of a problem on the "
                   "Action's side (not your key)",
}
DIFF_FALLBACK_WHY = ("the diff gate fails only a pull request that loosens the isolation posture; switching to the "
                     "scan's gate instead would suddenly fail CI on findings that were already there")


# ------------------------------------------------------------------------------------------------ counts
def findings(verdict, kind):
    return [f for f in (verdict or {}).get("findings") or [] if f.get("verdict") == kind]


def counts(targets):
    fc = ic = 0
    for t in targets:
        v = t.get("verdict")
        fc += len(findings(v, "FINDING"))
        ic += len(findings(v, "INDETERMINATE"))
    return fc, ic


# ------------------------------------------------------------------------------------------------ annotations
def annotation_level(finding, fail_severity):
    if finding.get("verdict") == "INDETERMINATE":
        return "warning"
    rank = SEVERITY_RANK.get(finding.get("severity"), 0)
    return "error" if rank >= SEVERITY_RANK[fail_severity] else "warning"


def finding_message(f):
    parts = list(f.get("facts") or [])
    cr = f.get("composition_regression")
    if cr:
        parts.append("composition regression: %s isolated by %s, weakened by %s"
                     % (cr.get("field"), cr.get("isolated_by"), cr.get("weakened_by")))
    if f.get("note"):
        parts.append("note: %s" % f["note"])
    return "; ".join(str(p) for p in parts) or f.get("verdict", "")


def annotations(run):
    """[(level, message, props)] in target order, then the detector's finding order (S1..S5)."""
    out = []
    for t in run["targets"]:
        v = t.get("verdict")
        if not v:
            continue
        for f in v.get("findings") or []:
            if f.get("verdict") not in ("FINDING", "INDETERMINATE"):
                continue
            rel, line, _method = location.locate(run["tree"], v, f, t["files"])
            props = {"title": "IsoCheck %s %s (%s) - %s: %s" % (f.get("class"), f.get("verdict"), f.get("severity"),
                                                               t["name"], CLASS_TITLE.get(f.get("class"), ""))}
            if rel is not None and run.get("tree_rel") is not None:
                props["file"] = (run["tree_rel"] + "/" + rel) if run["tree_rel"] else rel
                props["line"] = line
            out.append((annotation_level(f, run["fail_severity"]), finding_message(f), props))
    return out


def emit_annotations(run):
    for level, message, props in annotations(run):
        gh.command(level, message, **props)


# ------------------------------------------------------------------------------------------------ summary
def _verdict_cell(v):
    return {"FINDING": "**FINDING**", "INDETERMINATE": "INDETERMINATE"}.get(v, v)


def _snapshot_rows(verdict, analyzed_at):
    rows = []
    for s in verdict.get("snapshots_used") or []:
        try:
            got = date.fromisoformat(s["retrieved_at"])
            age = (date.fromisoformat(analyzed_at) - got).days
            stale_from = (got + timedelta(days=int(s["max_age_days"]) + 1)).isoformat()
        except (KeyError, TypeError, ValueError):
            age, stale_from = "?", "?"
        rows.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            gh.md(s.get("vendor")), gh.md(s.get("snapshot_id")), gh.md(s.get("retrieved_at")), age,
            gh.md(s.get("max_age_days")), stale_from, "**STALE**" if s.get("stale") else "no"))
    return rows


def _target_section(t, run):
    v = t["verdict"]
    lines = ["", "### %d. %s" % (t["n"], gh.md(t["name"])), ""]
    lines.append("Files (in this order): %s · overall **%s** · detector exit %d · report `reports/%d.json`"
                 % (", ".join(gh.md(f) for f in t["files"]), gh.md(v.get("overall")), t["result"]["code"], t["n"]))
    lines.append("")
    by_class = {f.get("class"): f for f in v.get("findings") or []}
    lines.append("| class | | verdict | severity |")
    lines.append("|---|---|---|---|")
    for c in CLASSES:
        cv = (v.get("class_verdicts") or {}).get(c, "")
        f = by_class.get(c)
        lines.append("| %s | %s | %s | %s |" % (c, CLASS_TITLE[c], _verdict_cell(gh.md(cv)),
                                              gh.md(f.get("severity")) if f else ""))
    for f in v.get("findings") or []:
        if f.get("verdict") not in ("FINDING", "INDETERMINATE"):
            continue
        lines.append("")
        lines.append("**%s %s — %s** (%s)" % (f.get("class"), CLASS_TITLE.get(f.get("class"), ""),
                                             gh.md(f.get("verdict")), gh.md(f.get("severity"))))
        for fact in f.get("facts") or []:
            lines.append("- %s" % gh.md(fact))
        cr = f.get("composition_regression")
        if cr:
            lines.append("- composition regression on %s: isolated by %s, weakened by %s"
                         % (gh.md(cr.get("field")), gh.md(cr.get("isolated_by")),
                            gh.md(cr.get("weakened_by"))))
        if f.get("note"):
            lines.append("- note: %s" % gh.md(f["note"]))
        win = (f.get("provenance") or {}).get("winning_source")
        if win:
            lines.append("- decided by: %s" % gh.md(win))
    notes = v.get("class_notes") or {}
    if notes:
        lines.append("")
        lines.append("Notes on classes that pass:")
        for c in sorted(notes):
            lines.append("- %s — %s" % (gh.md(c), gh.md(notes[c])))
    unresolved = v.get("unresolved_references") or []
    if unresolved:
        lines.append("")
        lines.append("Unresolved references (not supplied, so the affected classes are INDETERMINATE):")
        for u in unresolved:
            lines.append("- %s (from %s)" % (gh.md(u.get("ref")), gh.md(u.get("from"))))
    snaps = _snapshot_rows(v, run["analyzed_at"])
    lines.append("")
    if snaps:
        lines.append("Vendor snapshots bound to this target:")
        lines.append("")
        lines.append("| vendor | snapshot | retrieved | age at analyzed_at (days) | max age (days) | stale from | stale |")
        lines.append("|---|---|---|---|---|---|---|")
        lines.extend(snaps)
    else:
        lines.append("Vendor snapshots bound to this target: none.")
    return lines


# ------------------------------------------------------------------------------------------------ licence band
def free_reason(run):
    lic = run.get("licence")
    if lic is None:
        return "the licence state could not be used (see the licence step notes below)"
    if lic["state"] == "FREE_NO_KEY" and run.get("fork"):
        return ("no licence key reached this run: it is for a pull request from a fork (%s), and GitHub does not "
                "pass secrets to such runs" % gh.md(run["fork"]))
    return FREE_REASON.get(lic["state"], lic["state"])


def unverified_text(lic):
    return UNVERIFIED_CAUSE.get(lic.get("unverified_cause"), UNVERIFIED_CAUSE["no_answer"])


def _facts(lic):
    facts = "state `%s`" % lic["state"]
    if lic.get("expires_at"):
        facts += ", expires %s" % lic["expires_at"][:10]
    if lic.get("key_hash_prefix"):
        facts += ", key hash `%s…`" % lic["key_hash_prefix"]
    return facts


def licence_band(run):
    """The licence part of the summary, one line per entry (a Markdown quote block)."""
    lic, out = run.get("licence"), []
    if run["tier"] == "free":
        out.append("> **Free tier.** Licence state `%s`. Reason: %s." % (lic["state"] if lic else "none",
                                                                       free_reason(run)))
        if lic and lic["state"] == "FREE_UNCONFIGURED" and run.get("licence_key_given") and not run.get("fork"):
            out.append("> A licence key was given; it was not checked and was not sent anywhere.")
        if lic and lic["state"] == "FREE_EXPIRED" and lic.get("expires_at"):
            out.append("> The licence expired on %s and its %d-day grace period has ended. Buy a new licence key and "
                       "replace the secret." % (lic["expires_at"][:10], licence_state.GRACE_DAYS))
        if run.get("licence_loss_fails"):
            out.append("> **The step fails (exit 1): `on-licence-loss: fail` is set and the licence is no longer "
                       "usable.**")
        out.append("> The paid tier adds: %s. SARIF 2.1.0 and JUnit XML are included with it."
                   % "; ".join(PAID_FEATURES))
        return out
    st = lic["state"]
    if st == "PAID_UNVERIFIED":
        out.append("> [!WARNING]")
        out.append("> **Paid tier, unverified.** IsoCheck could not verify the licence key, so this run was treated "
                   "as paid (fail-open): %s. (%s)" % (unverified_text(lic), _facts(lic)))
    elif st == "PAID_EXPIRY_GRACE":
        out.append("> [!WARNING]")
        out.append("> **Paid tier, grace period.** The IsoCheck licence has expired; paid features stay on for the "
                   "grace period only%s. Renew the licence to keep them. (%s)"
                   % (" (until %s)" % licence_state.grace_end(lic["expires_at"]) if lic.get("expires_at") else "",
                      _facts(lic)))
        if lic.get("unverified_cause"):
            out.append("> The licence could not be re-checked on this run: %s." % unverified_text(lic))
    else:
        out.append("> **Paid tier.** Licence: %s%s." % (_facts(lic), " (from the licence cache)"
                                                        if st == "PAID_CACHED" else ""))
    nd = lic.get("expiry_notice_days")
    if nd is not None and lic.get("expires_at"):
        out.append("> **The IsoCheck licence expires on %s** (%s). Licences do not renew automatically: buy a new "
                   "licence key and replace the secret before then." % (
                       lic["expires_at"][:10], "in less than a day" if nd == 0 else
                       "in %d day%s" % (nd, "" if nd == 1 else "s")))
    for key, what in (("sarif-path", "SARIF 2.1.0"), ("junit-path", "JUnit XML")):
        if run.get("paid_outputs", {}).get(key):
            out.append("> %s: %s" % (what, gh.md(run["paid_outputs"][key])))
    return out


def fallback_lines(run):
    """§9.3: why this run is a report-only scan (empty for `mode: scan`)."""
    reason, mode = run.get("report_only_reason"), run.get("mode")
    if not reason:
        return []
    where = "the head working tree" if mode == "diff" else "the working tree only"
    if reason == "free":
        line = ("`mode: %s` needs the paid tier, so this run is a report-only scan of %s: FINDING and "
                "INDETERMINATE do not fail the step (exit 0); input errors still do (exit 2)." % (mode, where))
        if mode == "diff":
            line += " Not the scan's gate, because %s." % DIFF_FALLBACK_WHY
    else:
        line = ("`mode: %s` is not built yet in this version of the Action (%s), so this run is a report-only scan "
                "of %s: FINDING and INDETERMINATE do not fail the step (exit 0); input errors still do (exit 2)."
                % (mode, "T-6" if mode == "diff" else "T-7", where))
    if run.get("licence_loss_fails"):
        line += " `on-licence-loss: fail` makes it exit 1."
    return [line]


def emit_licence_annotations(run):
    lic = run.get("licence")
    if lic is None:
        return
    st = lic["state"]
    if st in ("FREE_INVALID", "FREE_EXPIRED"):
        gh.warning("IsoCheck ran in the free tier: %s. SARIF / JUnit and the paid modes are off."
                   % FREE_REASON[st], title="IsoCheck licence")
    elif st == "PAID_EXPIRY_GRACE":
        gh.warning("The IsoCheck licence has expired; paid features are on for the grace period only.",
                   title="IsoCheck licence")
    elif st == "PAID_UNVERIFIED":
        gh.warning("IsoCheck could not verify the licence key (%s); this run was treated as paid (fail-open)."
                   % unverified_text(lic), title="IsoCheck licence")
    if run.get("licence_loss_fails"):
        gh.error("the licence is no longer usable and `on-licence-loss: fail` is set; the step fails (exit 1).",
                 title="IsoCheck licence")


def _result_line(run):
    code = run["exit"]
    why = {0: "pass", 1: "a FINDING at or above fail-severity", 2: "input error or invalid configuration",
           3: "INDETERMINATE (indeterminate: fail)"}[code]
    if code == 1 and run.get("licence_loss_fails") and run.get("exit_before_licence") != 1:
        why = "`on-licence-loss: fail` after the licence was lost"
    return "**Result: exit %d** (%s). Detector exit codes, heaviest: %d." % (code, why, run["detector_exit"])


def summary(run):
    lines = ["## IsoCheck — %s (%s tier)" % ("scan" if not run.get("report_only") else
                                              "report-only scan (`mode: %s`)" % gh.md(run["mode"]), run["tier"]), ""]
    lines.extend(licence_band(run))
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
    lines.append("analyzed_at %s · fail-severity %s · indeterminate %s · tree %s · targets from %s"
                 % (run["analyzed_at"], run["fail_severity"], run["indeterminate"],
                    gh.md(run.get("tree_rel") or ".") if run.get("tree_rel") is not None else "(outside the workspace)",
                    "the `targets` input" if run["selection"] == "targets" else "discovery"))
    lines.append("")
    lines.append(_result_line(run))
    for line in fallback_lines(run):
        lines.append("")
        lines.append(line)
    lines.append("")
    if not run["targets"] and not run["skipped"]:
        lines.append("**No target was found.** Discovery looks for `.devcontainer/devcontainer.json`, "
                     "`.devcontainer.json`, `.devcontainer/<dir>/devcontainer.json` and the root Compose file "
                     "(with its default override). A Dockerfile on its own is not discovered: list it in `targets`.")
        return "\n".join(lines) + "\n"
    lines.append("| # | target | files | S1 | S2 | S3 | S4 | S5 | overall | detector exit |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for t in run["targets"]:
        v = t.get("verdict")
        files = ", ".join(gh.md(f) for f in t["files"])
        if v:
            cvs = [_verdict_cell(gh.md((v.get("class_verdicts") or {}).get(c, ""))) for c in CLASSES]
            lines.append("| %d | %s | %s | %s | %s | %d |" % (t["n"], gh.md(t["name"]), files, " | ".join(cvs),
                                                            gh.md(v.get("overall")), t["result"]["code"]))
        else:
            what = "input error" if t["result"]["kind"] == "input-error" else "no verdict (internal error)"
            lines.append("| %d | %s | %s | | | | | | %s: %s | %s |" % (
                t["n"], gh.md(t["name"]), files, what, gh.md(t["result"].get("message") or ""),
                t["result"]["code"] if t["result"]["code"] is not None else "—"))
    if run["skipped"]:
        lines.append("")
        lines.append("Not scanned:")
        for s in run["skipped"]:
            lines.append("- %s (%s): %s" % (gh.md(s["name"]), ", ".join(gh.md(f) for f in s["files"]),
                                            gh.md(s["detail"])))
    if run["selection"] == "discovery":
        lines.append("")
        lines.append("A Dockerfile on its own is not discovered; to check one, list it in `targets`.")
    for t in run["targets"]:
        if t.get("verdict"):
            lines.extend(_target_section(t, run))
    if run.get("internal_errors"):
        lines.append("")
        lines.append("Internal errors of the wrapper (`on-error: %s`):" % run["on_error"])
        for e in run["internal_errors"]:
            lines.append("- %s" % gh.md(e))
    lines.extend(licence_notes(run))
    return "\n".join(lines) + "\n"


def licence_notes(run):
    if not run.get("licence_notes"):
        return []
    return ["", "Licence step notes (not counted by `on-error`):"] + ["- %s" % gh.md(n) for n in run["licence_notes"]]
