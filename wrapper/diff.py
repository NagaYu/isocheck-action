"""Semantic diff (paid, `mode: diff`): BUSINESS-PHASE1-DESIGN.md §6, R-13, R-14; T-6.

A pure function of the two sides' verdict JSON documents (and the target names, files and report bytes the entry
point gives it): no clock, no network, no licence, no file read, never the detector (I-3). The gate (§6.6) is a
second pure function of the diff document and the gate settings; the document itself does not depend on them, so
one pair of trees gives the same `isocheck.diff/v1` bytes whatever the gate.

Pairs (`pair`): one per target name, in name order. status "both" | "target-added" (head only) | "target-removed"
(base only). A side is {"name", "files", "verdict" (dict or None), "report" (bytes or None), "result" {"kind",
"code"}}, the shape of the entry point's run record.

Class changes (§6.3): order PASS < INDETERMINATE < FINDING -> "regression" (up) / "improvement" (down); anything
else (NOT_APPLICABLE, a side without a verdict) -> "unordered". A target present on one side only is compared with
"every class PASS" on the other (BUSINESS-PHASE2-6.md §1.4 item 4), and its posture is not compared.

claim-withdrawn (§6.3): S3 "improvement", some isolation claim of base (effective_posture.claims with
implies_isolation true, compared by text) is not in head, and the egress.mode rank did not go up.

claim-added (BUSINESS-PHASE2-6.md §8 item 8, T-7 task 1; the mirror image of claim-withdrawn): a class "improvement"
(not already a claim-withdrawn), some claim of head (effective_posture.claims, any implies_isolation, compared by
text) is not in base, and no posture change of that class is a tightening. Today this is S4: a persistence-intent
comment ("datastore", ...) puts S4 out of class while the writable state-path bind stays. Reported first in the
summary; a warning by default, never counted by the gate unless fail-on-claim-added.

Posture (§6.3, the table confirmed in BUSINESS-PHASE2-6.md §1.2): `loosening`, `tightening`, `changed_unordered`.
A change with no direction is never a tightening. Entries: {"field", "class", "classes", "base", "head", "reason",
"source", "locator", "side"} (+ "graded" on loosening). source / locator: where the head (side "head") or, for
something removed, the base (side "base") sets it, when the verdict says so (§1.3 of the report); else null.
"graded": false when the head's S5 does not grade a dangerous capability it lists (the SPEC §1 S5 A1 firewall
exemption, read from the head's S5 facts); such a loosening is reported but the default gate does not count it
(report §1.4 item 1).

The wrapper never imports the detector; the constants below are copies of the vendored detector's (a test checks
that they agree): DANGEROUS_CAPS = isocheck.epm.DANGEROUS_CAPS, EGRESS_RANK = isocheck.composition._EGRESS_RANK,
S2_ENV_FROM = the `from` values isocheck.checks.core.check_s2 counts, DOCKER_SOCK_SPELLINGS =
isocheck.parsers.util.DOCKER_SOCK_SPELLINGS, CAP_FACT = the S5 fact text for a dangerous capability.

Serialisation: the detector's to_json rules (sorted keys, two-space indent, UTF-8, one trailing newline). Order:
targets by name, classes S1..S5, posture entries by field then value. No time, no absolute path, no licence
information (I-2, I-3); `report_sha256` names the verdict each side was made from.
"""
import hashlib
import json

from .render import CLASSES, SEVERITY_RANK
from .sarif import CLASS_SEVERITY

SCHEMA = "isocheck.diff/v1"
FILE_NAME = "isocheck-diff.json"
ORDER = {"PASS": 0, "INDETERMINATE": 1, "FINDING": 2}
DANGEROUS_CAPS = ("SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "BPF", "SYS_BOOT",
                  "SYS_RAWIO")
EGRESS_RANK = {"blocked": 2, "allowlist": 1, "open": 0, "unset": 0}
S2_ENV_FROM = ("host", "literal", "build_arg", "file")
DOCKER_SOCK_SPELLINGS = ("/var/run/docker.sock", "/run/docker.sock")
CAP_FACT = "dangerous capability added: %s"
FAIL_ON = ("loosening", "regression", "any-change", "none")
MOUNT_KEYS = ("source", "target", "rw", "is_host_path", "is_credential_path", "named")


def dumps(doc):
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _canon(v):
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


# ---------------------------------------------------------------------------------------------- ranks
def _bool_rank(good):
    """Rank of a boolean field: `good` (the isolated value) ranks 1, the other 0; anything else has no rank."""
    def rank(v):
        if not isinstance(v, bool):
            return None
        return 1 if v is good else 0
    return rank


def _egress_rank(v):
    return EGRESS_RANK.get(v) if isinstance(v, str) else None


def _ns_rank(v):
    if v == "host":
        return 0
    if v is None or v == "private":
        return 1
    return None


def _profile_rank(v):
    if v == "unconfined":
        return 0
    if v is None or isinstance(v, str):
        return 1
    return None


def _ape_rank(v):   # allow_priv_escalation: false (no-new-privileges) 2 > null (Docker default) 1 > true 0
    if v is None:
        return 1
    if isinstance(v, bool):
        return 0 if v else 2
    return None


def _ro_rank(v):    # read_only_rootfs: true 1 > false = null 0
    if v is None:
        return 0
    if isinstance(v, bool):
        return 1 if v else 0
    return None


def _skills_rank(v):
    if not isinstance(v, dict):
        return None
    return 0 if (v.get("mounted") and v.get("rw")) else 1


# (field, class, classes, rank). Values are read by the dotted field name from effective_posture.
SCALARS = (
    ("egress.mode", "S3", ("S3",), _egress_rank),
    ("egress.dns_controlled", "S3", ("S3",), _bool_rank(True)),
    ("privileged", "S5", ("S5",), _bool_rank(False)),
    ("docker_sock", "S5", ("S5",), _bool_rank(False)),
    ("namespaces.network", "S1", ("S1", "S5"), _ns_rank),
    ("namespaces.pid", "S5", ("S5",), _ns_rank),
    ("namespaces.ipc", "S5", ("S5",), _ns_rank),
    ("namespaces.uts", "S5", ("S5",), _ns_rank),
    ("user.is_root", "S5", ("S5",), _bool_rank(False)),
    ("user.has_sudo", "S5", ("S5",), _bool_rank(False)),
    ("seccomp", "S5", ("S5",), _profile_rank),
    ("apparmor", "S5", ("S5",), _profile_rank),
    ("allow_priv_escalation", "S5", ("S5",), _ape_rank),
    ("read_only_rootfs", "S5", ("S5",), _ro_rank),
    ("skills_store", "S4", ("S4",), _skills_rank),
)
# The provenance key of each field in the S5 finding (checks/core.check_s5's prov_keys).
S5_PROV = {"privileged": "privileged", "docker_sock": "docker_sock", "namespaces.network": "namespaces.network",
           "namespaces.pid": "namespaces.pid", "namespaces.ipc": "namespaces.ipc", "user.is_root": "user",
           "user.has_sudo": "user", "user.uid": "user", "seccomp": "seccomp", "apparmor": "apparmor",
           "allow_priv_escalation": "allow_priv_escalation", "read_only_rootfs": "read_only_rootfs"}


SCALAR_REASON = {"loosening": "less isolated", "tightening": "more isolated",
                 "changed_unordered": "changed, no isolation order between the two values"}


def _get(d, dotted):
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def norm_cap(c):
    return str(c).upper().replace("CAP_", "")


def risky_cap(c):
    c = norm_cap(c)
    return c == "ALL" or c in DANGEROUS_CAPS


# ---------------------------------------------------------------------------------------------- attribution
def _finding(verdict, cls):
    for f in (verdict or {}).get("findings") or []:
        if f.get("class") == cls:
            return f
    return None


def _prov_of(verdict, field):
    """(source, locator) of a scalar field from the verdict's findings' provenance, or (None, None)."""
    tries = []
    if field.startswith("egress."):
        tries.append(("S3", None))
    if field == "namespaces.network":
        tries.append(("S1", None))
    if field in S5_PROV:
        tries.append(("S5", S5_PROV[field]))
    if field == "skills_store":
        tries.append(("S4", "evidence"))
    for cls, key in tries:
        f = _finding(verdict, cls)
        if not f or f.get("verdict") != "FINDING":
            continue
        prov = f.get("provenance") or {}
        if key is None:
            p = prov
        elif key == "evidence":
            p = next((e for e in prov.get("evidence") or [] if isinstance(e, dict) and e.get("winning_source")), {})
        else:
            p = prov.get(key) or {}
        if isinstance(p, dict) and p.get("winning_source"):
            return p.get("winning_source"), p.get("locator")
    return None, None


def _cap_source(verdict, cap):
    f = _finding(verdict, "S5")
    cr = (f or {}).get("composition_regression") or {}
    if cr.get("field") == "capabilities.add[%s]" % cap:
        return cr.get("weakened_by"), None
    return None, None


def _attribute(entry, base_v, head_v, field):
    src, loc = _prov_of(head_v, field)
    side = "head"
    if src is None:
        src, loc = _prov_of(base_v, field)
        side = "base" if src is not None else None
    entry.update({"source": src, "locator": loc, "side": side})
    return entry


def _cap_graded(head_v, cap):
    """False when the head's S5 lists the dangerous capability without grading it (the S5 A1 firewall exemption):
    S5 PASS, or S5 FINDING whose facts do not name it. Unknown (INDETERMINATE, no verdict) counts as graded."""
    if cap == "ALL":
        return True
    cv = ((head_v or {}).get("class_verdicts") or {}).get("S5")
    if cv == "PASS":
        return False
    if cv == "FINDING":
        f = _finding(head_v, "S5") or {}
        return (CAP_FACT % cap) in (f.get("facts") or [])
    return True


# ---------------------------------------------------------------------------------------------- posture
def _entry(field, cls, classes, base, head, reason):
    return {"field": field, "class": cls, "classes": list(classes), "base": base, "head": head, "reason": reason}


def _direction(rank, b, h):
    if b == h and type(b) is type(h):
        return None
    rb, rh = rank(b), rank(h)
    if rb is None or rh is None or rb == rh:
        return "changed_unordered"
    return "loosening" if rh < rb else "tightening"


def _mount_view(m):
    return {k: m.get(k) for k in MOUNT_KEYS}


def _is_sock(m):
    src, tgt = m.get("source") or "", m.get("target") or ""
    return any(s in src or s in tgt for s in DOCKER_SOCK_SPELLINGS)


def _host_rw_bind(m):
    return bool(m.get("is_host_path")) and bool(m.get("rw")) and not _is_sock(m)


def _mount_key(m):
    t = m.get("target")
    return ("target", t) if t is not None else ("source", m.get("source"))


def _mount_changes(bp, hp, out):
    def group(p):
        g = {}
        for m in (p or {}).get("mounts") or []:
            if isinstance(m, dict):
                g.setdefault(_canon(_mount_key(m)), []).append(m)
        return g

    bg, hg = group(bp), group(hp)
    for k in sorted(set(bg) | set(hg)):
        bl, hl = bg.get(k, []), hg.get(k, [])
        bviews, hviews = [_canon(_mount_view(m)) for m in bl], [_canon(_mount_view(m)) for m in hl]
        if sorted(bviews) == sorted(hviews):
            continue
        if len(bl) == 1 and len(hl) == 1:
            _mount_pair(bl[0], hl[0], out)
            continue
        for m, v in zip(bl, bviews):
            if v not in hviews:
                _mount_one(m, "removed", out)
        for m, v in zip(hl, hviews):
            if v not in bviews:
                _mount_one(m, "added", out)


def _mount_src(m, side):
    return {"source": m.get("source_file"), "locator": m.get("_locator"), "side": side}


def _mount_one(m, how, out):
    view = _mount_view(m)
    base, head = (None, view) if how == "added" else (view, None)
    side = "head" if how == "added" else "base"
    kind = "loosening" if how == "added" else "tightening"
    hit = False
    if m.get("is_credential_path"):
        e = _entry("mounts", "S2", ("S2",), base, head, "credential path mount %s" % how)
        e.update(_mount_src(m, side))
        out[kind].append(e)
        hit = True
    if _host_rw_bind(m):
        e = _entry("mounts", "S4", ("S4",), base, head, "writable host bind %s" % how)
        e.update(_mount_src(m, side))
        out[kind].append(e)
        hit = True
    if not hit:
        e = _entry("mounts", "S4", ("S2", "S4"), base, head, "mount %s (no isolation direction)" % how)
        e.update(_mount_src(m, side))
        out["changed_unordered"].append(e)


def _mount_pair(b, h, out):
    bv, hv = _mount_view(b), _mount_view(h)
    found = False
    for cls, reason, bflag, hflag in (
            ("S2", "credential path", bool(b.get("is_credential_path")), bool(h.get("is_credential_path"))),
            ("S4", "writable host bind", _host_rw_bind(b), _host_rw_bind(h))):
        if bflag == hflag:
            continue
        kind = "loosening" if hflag else "tightening"
        e = _entry("mounts", cls, (cls,), bv, hv, "%s %s at the same target" % (reason, "made" if hflag else
                                                                              "removed"))
        e.update(_mount_src(h if hflag else b, "head" if hflag else "base"))
        out[kind].append(e)
        found = True
    if (b.get("rw") is False and h.get("rw") is True) or (b.get("rw") is True and h.get("rw") is False):
        # not already reported as a host-bind change; the docker socket is S5 (docker_sock), not S4
        if _host_rw_bind(b) == _host_rw_bind(h) and not _is_sock(h):
            up = h.get("rw") is True
            e = _entry("mounts", "S4", ("S4",), bv, hv, "read-only -> writable at the same target" if up
                       else "writable -> read-only at the same target")
            e.update(_mount_src(h if up else b, "head" if up else "base"))
            out["loosening" if up else "tightening"].append(e)
            found = True
    if not found:
        e = _entry("mounts", "S4", ("S2", "S4"), bv, hv, "mount changed (no isolation direction)")
        e.update(_mount_src(h, "head"))
        out["changed_unordered"].append(e)


def _env_changes(bp, hp, out):
    def secretish(p):
        d = {}
        for e in (p or {}).get("env") or []:
            if isinstance(e, dict) and e.get("looks_secretish") is True and e.get("from") in S2_ENV_FROM:
                d.setdefault(_canon([e.get("key"), e.get("from")]), e)
        return d

    bd, hd = secretish(bp), secretish(hp)
    for k in sorted(set(bd) ^ set(hd)):
        added = k in hd
        e0 = hd[k] if added else bd[k]
        view = {"key": e0.get("key"), "from": e0.get("from")}
        e = _entry("env", "S2", ("S2",), None if added else view, view if added else None,
                   "secret-looking variable %s" % ("added" if added else "removed"))
        e.update({"source": e0.get("source_file"), "locator": e0.get("_locator"), "side": "head" if added else "base"})
        out["loosening" if added else "tightening"].append(e)


def _list_changes(bp, hp, head_v, base_v, out):
    # egress.allow: an added destination loosens
    ba = [x for x in (_get(bp, "egress.allow") or [])]
    ha = [x for x in (_get(hp, "egress.allow") or [])]
    for x in sorted({_canon(v) for v in ha} - {_canon(v) for v in ba}):
        out["loosening"].append(_attribute(_entry("egress.allow", "S3", ("S3",), None, json.loads(x),
                                                  "egress destination allowed"), base_v, head_v, "egress.allow"))
    for x in sorted({_canon(v) for v in ba} - {_canon(v) for v in ha}):
        out["tightening"].append(_attribute(_entry("egress.allow", "S3", ("S3",), json.loads(x), None,
                                                   "egress destination no longer allowed"), base_v, head_v,
                                            "egress.allow"))
    # egress_enforcers: a lifecycle firewall removed loosens; keyed by (hook, command)
    def enf(p):
        d = {}
        for e in (p or {}).get("egress_enforcers") or []:
            if isinstance(e, dict):
                d.setdefault(_canon([e.get("hook"), e.get("command")]), e)
        return d
    be, he = enf(bp), enf(hp)
    for k in sorted(set(be) ^ set(he)):
        added = k in he
        e0 = he[k] if added else be[k]
        view = {"hook": e0.get("hook"), "command": e0.get("command")}
        loc = e0.get("locator")
        src = loc.rsplit(":", 1)[0] if isinstance(loc, str) and ":" in loc else None
        e = _entry("egress_enforcers", "S3", ("S3",), None if added else view, view if added else None,
                   "lifecycle egress firewall %s" % ("added" if added else "removed"))
        e.update({"source": src, "locator": loc, "side": "head" if added else "base"})
        out["tightening" if added else "loosening"].append(e)
    # capabilities
    for fld in ("add", "drop"):
        bs = {norm_cap(c) for c in (_get(bp, "capabilities." + fld) or [])}
        hs = {norm_cap(c) for c in (_get(hp, "capabilities." + fld) or [])}
        for cap in sorted(bs ^ hs):
            added = cap in hs
            loosens = added if fld == "add" else not added
            e = _entry("capabilities." + fld, "S5", ("S5",), None if added else cap, cap if added else None,
                       "capability %s %s" % (cap, "added to " + fld if added else "removed from " + fld))
            src = None
            if fld == "add" and added:
                src, _ = _cap_source(head_v, cap)
            e.update({"source": src, "locator": None, "side": "head" if src else None})
            if not risky_cap(cap):
                out["changed_unordered"].append(e)
            elif loosens:
                e["graded"] = _cap_graded(head_v, cap) if fld == "add" else True
                out["loosening"].append(e)
            else:
                out["tightening"].append(e)


def posture_changes(base_v, head_v):
    """{"loosening", "tightening", "changed_unordered"} between two verdicts' effective_posture."""
    bp = (base_v or {}).get("effective_posture") or {}
    hp = (head_v or {}).get("effective_posture") or {}
    out = {"loosening": [], "tightening": [], "changed_unordered": []}
    for field, cls, classes, rank in SCALARS:
        b, h = _get(bp, field), _get(hp, field)
        d = _direction(rank, b, h)
        if d is None:
            continue
        e = _attribute(_entry(field, cls, classes, b, h, SCALAR_REASON[d]), base_v, head_v, field)
        if d == "loosening":
            e["graded"] = True
        out[d].append(e)
    bu, hu = bp.get("user") or {}, hp.get("user") or {}
    if (bu.get("uid") != hu.get("uid") and bu.get("is_root") == hu.get("is_root")
            and bu.get("has_sudo") == hu.get("has_sudo")):
        out["changed_unordered"].append(_attribute(
            _entry("user.uid", "S5", ("S5",), bu.get("uid"), hu.get("uid"), "runtime user changed, root unchanged"),
            base_v, head_v, "user.uid"))
    _list_changes(bp, hp, head_v, base_v, out)
    _mount_changes(bp, hp, out)
    _env_changes(bp, hp, out)
    for k in out:
        out[k].sort(key=lambda e: (e["field"], _canon(e["base"]), _canon(e["head"]), e["class"], e["reason"]))
    return out


# ---------------------------------------------------------------------------------------------- classes, findings
def class_change(b, h):
    if b == h:
        return None
    if b in ORDER and h in ORDER:
        return "regression" if ORDER[h] > ORDER[b] else "improvement"
    return "unordered"


def iso_claims(verdict):
    return sorted({c.get("text") for c in _get(verdict, "effective_posture.claims") or []
                   if isinstance(c, dict) and c.get("implies_isolation") is True and isinstance(c.get("text"), str)})


def claim_withdrawn(base_v, head_v):
    """The isolation claims withdrawn (base texts missing from head) when the egress rank did not go up, else []."""
    gone = sorted(set(iso_claims(base_v)) - set(iso_claims(head_v)))
    if not gone:
        return []
    rb = _egress_rank(_get(base_v, "effective_posture.egress.mode"))
    rh = _egress_rank(_get(head_v, "effective_posture.egress.mode"))
    if rb is not None and rh is not None and rh > rb:
        return []
    return gone


def claim_texts(verdict):
    return sorted({c.get("text") for c in _get(verdict, "effective_posture.claims") or []
                   if isinstance(c, dict) and isinstance(c.get("text"), str)})


def claim_added(base_v, head_v, cls, tightening):
    """The claims added (head texts missing from base) when no tightening of `cls` came with them, else []."""
    added = sorted(set(claim_texts(head_v)) - set(claim_texts(base_v)))
    if not added or any(cls in (e.get("classes") or [e.get("class")]) for e in tightening):
        return []
    return added


def _fview(f):
    v = {"verdict": f.get("verdict"), "severity": f.get("severity"), "facts": sorted({str(x) for x in
                                                                                       f.get("facts") or []})}
    cr = f.get("composition_regression")
    v["composition_regression"] = ({"field": cr.get("field"), "isolated_by": cr.get("isolated_by"),
                                    "weakened_by": cr.get("weakened_by")} if isinstance(cr, dict) else None)
    return v


def findings_changes(base_v, head_v):
    def by_class(v):
        return {f.get("class"): f for f in (v or {}).get("findings") or []
                if isinstance(f, dict) and f.get("verdict") in ("FINDING", "INDETERMINATE")}
    bf, hf = by_class(base_v), by_class(head_v)
    out = {"added": [], "removed": [], "changed": []}
    for c in CLASSES:
        b, h = bf.get(c), hf.get(c)
        if b is None and h is None:
            continue
        if b is None:
            v = _fview(h)
            out["added"].append(dict(v, **{"class": c, "regression_attached": v["composition_regression"] is not None}))
        elif h is None:
            out["removed"].append(dict(_fview(b), **{"class": c}))
        else:
            bv, hv = _fview(b), _fview(h)
            if bv != hv:
                out["changed"].append({"class": c, "base": bv, "head": hv,
                                       "regression_attached": hv["composition_regression"] is not None
                                       and bv["composition_regression"] is None})
    return out


def _context(base_v, head_v):
    def claims(v):
        return {_canon(c): c for c in _get(v, "effective_posture.claims") or [] if isinstance(c, dict)}

    def unresolved(v):
        return {_canon(u): u for u in (v or {}).get("unresolved_references") or [] if isinstance(u, dict)}

    def sources(v):
        return {s.get("path"): s for s in _get(v, "effective_posture.sources") or [] if isinstance(s, dict)}

    bc, hc = claims(base_v), claims(head_v)
    bu, hu = unresolved(base_v), unresolved(head_v)
    bs, hs = sources(base_v), sources(head_v)
    return {
        "claims": {"added": [hc[k] for k in sorted(set(hc) - set(bc))],
                   "removed": [bc[k] for k in sorted(set(bc) - set(hc))]},
        "snapshots": {"base": (base_v or {}).get("snapshots_used") if base_v else None,
                      "head": (head_v or {}).get("snapshots_used") if head_v else None},
        "unresolved": {"added": [hu[k] for k in sorted(set(hu) - set(bu))],
                       "removed": [bu[k] for k in sorted(set(bu) - set(hu))]},
        "sources": {"added": sorted(p for p in hs if p not in bs and isinstance(p, str)),
                    "removed": sorted(p for p in bs if p not in hs and isinstance(p, str)),
                    "modified": sorted(p for p in hs if p in bs and isinstance(p, str)
                                       and hs[p].get("sha256") != bs[p].get("sha256"))},
    }


def _side(s):
    if s is None:
        return None
    v = s.get("verdict")
    out = {"files": list(s["files"]),
           "report_sha256": hashlib.sha256(s["report"]).hexdigest() if s.get("report") is not None else None,
           "exit_code": v.get("exit_code") if v else None, "overall": v.get("overall") if v else None,
           "verdict": bool(v)}
    if not v:
        out["error"] = (s.get("result") or {}).get("kind")
    return out


def target_diff(name, base, head):
    """One entry of `targets`. base / head: a side dict or None (absent from that tree)."""
    status = "both" if base and head else ("target-added" if head else "target-removed")
    bv = base.get("verdict") if base else None
    hv = head.get("verdict") if head else None
    bfiles = list(base["files"]) if base else []
    hfiles = list(head["files"]) if head else []
    t = {"name": name, "status": status, "base": _side(base), "head": _side(head),
         "files_change": {"added": [f for f in hfiles if f not in bfiles],
                          "removed": [f for f in bfiles if f not in hfiles]}}
    posture = posture_changes(bv, hv) if bv and hv else {"loosening": [], "tightening": [], "changed_unordered": []}
    classes = []
    withdrawn = []
    for c in CLASSES:
        b = (bv.get("class_verdicts") or {}).get(c) if bv else ("PASS" if status == "target-added" else None)
        h = (hv.get("class_verdicts") or {}).get(c) if hv else ("PASS" if status == "target-removed" else None)
        ch = class_change(b, h)
        if ch is None:
            continue
        entry = {"class": c, "base": b if base else None, "head": h if head else None, "change": ch}
        if c == "S3" and ch == "improvement" and bv and hv:
            withdrawn = claim_withdrawn(bv, hv)
            if withdrawn:
                entry["change"] = "claim-withdrawn"
                entry["withdrawn_claims"] = withdrawn
        if entry["change"] == "improvement" and bv and hv:
            added = claim_added(bv, hv, c, posture["tightening"])
            if added:
                entry["change"] = "claim-added"
                entry["added_claims"] = added
        classes.append(entry)
    t["classes"] = classes
    t.update(posture)
    t["findings"] = findings_changes(bv, hv)
    t["context"] = _context(bv, hv)
    return t


def build(pairs, analyzed_at):
    """pairs: [(name, base side or None, head side or None)]. Returns the isocheck.diff/v1 document."""
    targets = [target_diff(n, b, h) for n, b, h in sorted(pairs, key=lambda p: p[0])]
    s = {"regression_count": 0, "loosening_count": 0, "claim_withdrawn_count": 0, "claim_added_count": 0,
         "indeterminate_new_count": 0, "targets_added": 0, "targets_removed": 0}
    for t in targets:
        for c in t["classes"]:
            if c["change"] == "regression":
                s["regression_count"] += 1
                if c["head"] == "INDETERMINATE":
                    s["indeterminate_new_count"] += 1
            elif c["change"] == "claim-withdrawn":
                s["claim_withdrawn_count"] += 1
            elif c["change"] == "claim-added":
                s["claim_added_count"] += 1
        s["loosening_count"] += len(t["loosening"])
        s["targets_added"] += t["status"] == "target-added"
        s["targets_removed"] += t["status"] == "target-removed"
    return {"schema": SCHEMA, "analyzed_at": analyzed_at, "targets": targets, "summary": s}


def render(pairs, analyzed_at):
    return dumps(build(pairs, analyzed_at)).encode("utf-8")


# ---------------------------------------------------------------------------------------------- gate (§6.6)
def gate(doc, fail_on="loosening", fail_severity="High", fail_on_claim_withdrawn=False, indeterminate="warn",
         fail_on_claim_added=False):
    """{"result": "pass" | "fail", "fails": [...], "warnings": [...]}: one line per item, in document order.

    loosening (default): a class regression to FINDING, or a graded loosening, in a class at or above
    fail-severity (report §1.4 item 2). regression: a class regression to FINDING at or above fail-severity.
    any-change: any change except tightening and improvement (report §1.4 item 3). none: never fails.
    Every mode except none: a regression PASS -> INDETERMINATE fails only with `indeterminate: fail` (D-18);
    claim-withdrawn fails only with fail-on-claim-withdrawn, claim-added only with fail-on-claim-added."""
    fr = SEVERITY_RANK[fail_severity]

    def at_or_above(classes):
        return any(SEVERITY_RANK[CLASS_SEVERITY[c]] >= fr for c in classes if c in CLASS_SEVERITY)

    fails, warns = [], []
    for t in doc["targets"]:
        n = t["name"]
        if fail_on == "any-change" and t["status"] != "both":
            fails.append("%s: %s" % (n, t["status"]))
        for c in t["classes"]:
            line = "%s: %s %s -> %s (%s)" % (n, c["class"], c["base"], c["head"], c["change"])
            ch = c["change"]
            hit = False
            if ch == "claim-withdrawn":
                hit = fail_on_claim_withdrawn
            elif ch == "claim-added":
                hit = fail_on_claim_added
            elif ch == "regression" and c["head"] == "INDETERMINATE":
                hit = indeterminate == "fail"
            elif ch == "regression":
                hit = fail_on == "any-change" or (fail_on in ("loosening", "regression") and at_or_above([c["class"]]))
            elif ch == "unordered":
                hit = fail_on == "any-change"
            if ch == "improvement":
                continue
            (fails if hit and fail_on != "none" else warns).append(line)
        for e in t["loosening"]:
            line = "%s: loosening %s (%s)%s" % (n, e["field"], e["reason"], "" if e.get("graded", True)
                                                 else " [not graded by the head's S5]")
            hit = fail_on == "any-change" or (fail_on == "loosening" and e.get("graded", True)
                                              and at_or_above(e["classes"]))
            (fails if hit else warns).append(line)
        if fail_on == "any-change":
            for e in t["changed_unordered"]:
                fails.append("%s: changed %s (%s)" % (n, e["field"], e["reason"]))
            fc = t["findings"]
            if fc["added"] or fc["removed"] or fc["changed"]:
                fails.append("%s: findings changed" % n)
            if t["files_change"]["added"] or t["files_change"]["removed"]:
                fails.append("%s: target files changed" % n)
    return {"result": "fail" if fails else "pass", "fails": fails, "warnings": warns}
