"""Composition engine (SPEC §3).

Folds an ordered list of ``Layer`` objects (lowest precedence first: vendor
defaults → base → overrides → inline) into one ``EPM`` with per-field
provenance, and detects ``composition_regression`` — a higher-precedence source
weakening a class a lower one had isolated. This is the headline capability.

Pure: ``compose_layers`` reads only the layers it is given. All filesystem I/O
and reference resolution happens in ``loader.py`` before this runs.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Optional

from .epm import EPM, FieldProvenance, Layer, firewall_cap_exemption, is_dangerous_cap, is_firewall_cap

# egress isolation ranking: higher = more isolated
_EGRESS_RANK = {"blocked": 2, "allowlist": 1, "open": 0, "unset": 0}

_SCALAR_FIELDS = (
    # (layer_attr, epm_target, locator_key)
    ("privileged", "privileged", "privileged"),
    ("user", "user", "user"),
    ("seccomp", "seccomp", "seccomp"),
    ("apparmor", "apparmor", "apparmor"),
    ("egress", "egress", "egress"),
    ("read_only_rootfs", "read_only_rootfs", "read_only_rootfs"),
    ("allow_priv_escalation", "allow_priv_escalation", "allow_priv_escalation"),
    ("vendor", "vendor", "vendor"),
)

_NAMESPACE_FIELDS = (
    ("net_namespace", "network", "namespaces.network"),
    ("pid_namespace", "pid", "namespaces.pid"),
    ("ipc_namespace", "ipc", "namespaces.ipc"),
    ("uts_namespace", "uts", "namespaces.uts"),
)


def compose_layers(layers: list[Layer]) -> tuple[EPM, dict]:
    epm = EPM()
    regressions: dict[str, dict] = {}
    if not layers:
        return epm, regressions

    epm.sources = [
        {"path": ly.path, "format": ly.format, "sha256": ly.sha256} for ly in layers
    ]
    base_path = layers[0].path

    layers = _resolve_compose_networks(layers)
    _fold_scalars(epm, layers)
    _fold_namespaces(epm, layers)
    _fold_docker_sock(epm, layers)
    _fold_skills_store(epm, layers)
    _fold_sequences(epm, layers)
    _collect_claims(epm, layers)
    _fold_amendment_a1(epm, layers)
    _fold_read_only_claims(epm, layers)

    _detect_regressions(epm, regressions, base_path)
    return epm, regressions


# --------------------------------------------------------------------------- #
# Compose networks across -f files (GATE2-FIX2-REPORT §3)


def _resolve_compose_networks(layers: list[Layer]) -> list[Layer]:
    """Decide network-derived egress against the MERGED top-level ``networks:``
    definitions, not each file's own. Top-level mappings merge across -f files
    and a higher file's ``internal`` replaces a lower one (docs/merge-citations.md),
    so an override that only redefines ``internal`` changes the effective
    egress of a service a lower file attached to that network. Such a file is
    therefore treated as speaking to egress (the same principle as the
    ``network_mode`` fix, GATE2-FIX-REPORT §2). Returns copies; the input
    layers are not mutated."""
    if not any(ly.compose_network_internal or ly.compose_service_networks for ly in layers):
        return layers
    internal: dict[str, bool] = {}
    attached: Optional[list[str]] = None
    out: list[Layer] = []
    for ly in layers:
        if ly.format != "compose":
            out.append(ly)
            continue
        internal.update(ly.compose_network_internal)
        new = ly
        if ly.compose_network_mode:
            attached = None  # egress decided by network_mode in this file
        elif ly.compose_service_networks is not None:
            # A service's `networks` MERGES across -f files: the mapping form
            # merges by key ("adding missing entries"), the list form appends
            # (compose-spec 13-merge.md). Either way the service is attached
            # to the union of the networks every file names, in first-seen
            # order — a higher file does not detach it from a lower file's
            # network. (GATE2-FIX3-REPORT §3)
            attached = list(attached or [])
            for n in ly.compose_service_networks:
                if n not in attached:
                    attached.append(n)
            base_loc = (ly.locators.get("egress") or "").split(" (internal)")[0]
            new = _with_network_egress(ly, attached, internal, base_loc, suffix=True)
        elif attached is not None:
            touched = sorted(n for n in attached if n in ly.compose_network_internal)
            if touched:
                loc = ", ".join(f"networks.{n}.internal" for n in touched)
                new = _with_network_egress(ly, attached, internal, loc, suffix=False)
        out.append(new)
    return out


def _with_network_egress(
    ly: Layer, names: list[str], internal: dict, locator: str, suffix: bool
) -> Layer:
    all_internal = all(internal.get(n, False) for n in names)
    locators = dict(ly.locators)
    locators["egress"] = locator + (" (internal)" if suffix and all_internal else "")
    return replace(
        ly,
        egress={"mode": "blocked" if all_internal else "open", "allow": [], "dns_controlled": False},
        locators=locators,
    )


# --------------------------------------------------------------------------- #
# scalar folding


def _fold_scalars(epm: EPM, layers: list[Layer]) -> None:
    for attr, target, lockey in _SCALAR_FIELDS:
        prov: Optional[FieldProvenance] = None
        for ly in layers:
            val = getattr(ly, attr)
            if val is None:
                continue
            locator = ly.locators.get(lockey)
            if prov is None:
                prov = FieldProvenance(
                    value=val, winning_source=ly.path, locator=locator
                )
            else:
                prov.overridden_sources.append((prov.winning_source, prov.value))
                prov.value = val
                prov.winning_source = ly.path
                prov.locator = locator
        if prov is not None:
            _apply_scalar(epm, target, prov.value)
            epm.provenance[target] = prov


def _apply_scalar(epm: EPM, target: str, value) -> None:
    if target == "egress":
        epm.egress = value
    else:
        setattr(epm, target, value)


def _fold_namespaces(epm: EPM, layers: list[Layer]) -> None:
    for attr, nskey, lockey in _NAMESPACE_FIELDS:
        prov: Optional[FieldProvenance] = None
        for ly in layers:
            val = getattr(ly, attr)
            if val is None:
                continue
            locator = ly.locators.get(lockey)
            if prov is None:
                prov = FieldProvenance(val, ly.path, locator)
            else:
                prov.overridden_sources.append((prov.winning_source, prov.value))
                prov.value = val
                prov.winning_source = ly.path
                prov.locator = locator
        if prov is not None:
            epm.namespaces[nskey] = prov.value
            epm.provenance[lockey] = prov


def _fold_docker_sock(epm: EPM, layers: list[Layer]) -> None:
    for ly in layers:
        if ly.docker_sock:
            epm.docker_sock = True
            epm.provenance["docker_sock"] = FieldProvenance(
                True, ly.path, ly.locators.get("docker_sock")
            )
            break


def _fold_skills_store(epm: EPM, layers: list[Layer]) -> None:
    prov: Optional[FieldProvenance] = None
    for ly in layers:
        if ly.skills_store is None:
            continue
        if prov is None:
            prov = FieldProvenance(dict(ly.skills_store), ly.path, ly.locators.get("skills_store"))
        else:
            prov.overridden_sources.append((prov.winning_source, prov.value))
            prov.value = dict(ly.skills_store)
            prov.winning_source = ly.path
    if prov is not None:
        epm.skills_store = prov.value
        epm.provenance["skills_store"] = prov


# --------------------------------------------------------------------------- #
# sequence folding


def _fold_sequences(epm: EPM, layers: list[Layer]) -> None:
    # cap_add / cap_drop: general sequence rule = append (Compose spec 13-merge
    # "appending values from the overriding Compose file"); deduped by name.
    cap_add: list[str] = []
    cap_add_src: dict[str, str] = {}
    cap_drop: list[str] = []
    # mounts: Compose merges volumes by their unique key (target) — a later
    # source at the same target REPLACES the earlier one (13-merge "Unique
    # resources"). We therefore key mounts by target so a base :ro → override
    # :rw at the same path is caught as the S4 regression.
    by_target: dict[str, dict] = {}
    target_order: list[str] = []
    extra_mounts: list[dict] = []

    for ly in layers:
        for c in ly.cap_add:
            norm = c.upper().replace("CAP_", "")
            if norm not in cap_add:
                cap_add.append(norm)
                cap_add_src[norm] = ly.path
        for c in ly.cap_drop:
            norm = c.upper().replace("CAP_", "")
            if norm not in cap_drop:
                cap_drop.append(norm)
        for m in ly.mounts:
            entry = dict(m)
            entry["source_file"] = ly.path
            tgt = m.get("target")
            if tgt is None:
                extra_mounts.append(entry)
                continue
            if tgt in by_target:
                prev = by_target[tgt]
                entry["_overrode"] = {"source": prev.get("source_file"), "rw": prev.get("rw")}
            else:
                target_order.append(tgt)
            by_target[tgt] = entry
        for v in ly.volumes:
            entry = dict(v)
            entry["source_file"] = ly.path
            epm.volumes.append(entry)
        for e in ly.env:
            entry = dict(e)
            entry["source_file"] = ly.path
            epm.env.append(entry)

    epm.mounts = [by_target[t] for t in target_order] + extra_mounts
    epm.capabilities["add"] = cap_add
    epm.capabilities["drop"] = cap_drop
    epm._cap_add_src = cap_add_src  # type: ignore[attr-defined]


def _fold_amendment_a1(epm: EPM, layers: list[Layer]) -> None:
    """SPEC §1 A1 (D-14, D-16): lifecycle firewall commands and Features append
    across layers; the runtime image facts (base image, sudo grants) come from
    the highest-precedence Dockerfile layer, which defines the running image."""
    for ly in layers:
        for e in ly.lifecycle_firewall:
            epm.egress_enforcers.append(dict(e))
        for f in ly.features:
            if f not in epm.features:
                epm.features.append(f)
    dockerfiles = [ly for ly in layers if ly.format == "dockerfile"]
    if dockerfiles:
        top = dockerfiles[-1]
        epm.base_image = top.base_image
        epm.sudo_grants = [dict(g) for g in top.sudo_grants]
        epm.sudo_unknown = bool(top.sudo_unknown)


def _fold_read_only_claims(epm: EPM, layers: list[Layer]) -> None:
    """Same-file `extends` read-only declarations the extending service made
    writable (GATE2-FIX3-REPORT §5); read by the S5 check."""
    for ly in layers:
        for loc in ly.read_only_rootfs_claims:
            epm.read_only_rootfs_claims.append({"source": ly.path, "locator": loc})


def _collect_claims(epm: EPM, layers: list[Layer]) -> None:
    seen: set[tuple] = set()
    for ly in layers:
        for c in ly.claims:
            key = (c.get("source"), c.get("text"), c.get("implies_isolation"))
            if key in seen:
                continue
            seen.add(key)
            epm.claims.append(c)


# --------------------------------------------------------------------------- #
# regression detection


def _detect_regressions(epm: EPM, regressions: dict, base_path: str) -> None:
    # egress weakened (S3)
    prov = epm.provenance.get("egress")
    if prov is not None and prov.overridden_sources:
        win_rank = _EGRESS_RANK.get(prov.value.get("mode", "unset"), 0)
        for src, old in prov.overridden_sources:
            if _EGRESS_RANK.get((old or {}).get("mode", "unset"), 0) > win_rank:
                regressions["S3"] = {
                    "isolated_by": src,
                    "weakened_by": prov.winning_source,
                    "field": "egress",
                }
                break

    # privileged flipped false -> true (S5)
    _scalar_regression(epm, regressions, "privileged", "S5", lambda old, new: old is False and new is True)
    # root regression (S5)
    puser = epm.provenance.get("user")
    if puser is not None:
        for src, old in puser.overridden_sources:
            if isinstance(old, dict) and old.get("is_root") is False and epm.user.get("is_root"):
                regressions["S5"] = {
                    "isolated_by": src,
                    "weakened_by": puser.winning_source,
                    "field": "user",
                }
                break
    # seccomp / apparmor confined -> unconfined (S5)
    for fld in ("seccomp", "apparmor"):
        p = epm.provenance.get(fld)
        if p is not None and p.value == "unconfined":
            for src, old in p.overridden_sources:
                if old not in (None, "unconfined"):
                    regressions.setdefault(
                        "S5",
                        {"isolated_by": src, "weakened_by": p.winning_source, "field": fld},
                    )
                    break
    # read-only rootfs true -> false (S5)
    _scalar_regression(epm, regressions, "read_only_rootfs", "S5", lambda old, new: old is True and new is False)

    # network private -> host (S1)
    pnet = epm.provenance.get("namespaces.network")
    if pnet is not None and epm.namespaces.get("network") == "host":
        for src, old in pnet.overridden_sources:
            if old == "private":
                regressions["S1"] = {
                    "isolated_by": src,
                    "weakened_by": pnet.winning_source,
                    "field": "namespaces.network",
                }
                break

    # dangerous cap added by a non-base override (S5) — caps only grow (SPEC §3)
    if "S5" not in regressions and len(epm.sources) >= 2:
        cap_src = getattr(epm, "_cap_add_src", {})
        fw_exempt = firewall_cap_exemption(epm) is not None  # SPEC §1 S5 A1
        for cap in epm.capabilities["add"]:
            if fw_exempt and is_firewall_cap(cap):
                continue
            if is_dangerous_cap(cap) and cap_src.get(cap) not in (None, base_path):
                regressions["S5"] = {
                    "isolated_by": base_path,
                    "weakened_by": cap_src[cap],
                    "field": f"capabilities.add[{cap}]",
                }
                break

    # mount flipped read-only -> read-write at the same target by a higher
    # source (S4) — a true composition regression (a lower layer had that
    # target isolated read-only). A mount that only ever appears in one layer
    # is NOT a regression (nothing lower isolated it), so it is not attributed.
    for m in epm.mounts:
        ov = m.get("_overrode")
        if ov and ov.get("rw") is False and m.get("rw") is True:
            regressions.setdefault(
                "S4",
                {"isolated_by": ov.get("source"), "weakened_by": m.get("source_file"), "field": "mounts"},
            )
            break
    # skills store ro -> rw (S4)
    pss = epm.provenance.get("skills_store")
    if pss is not None and pss.value.get("rw"):
        for src, old in pss.overridden_sources:
            if isinstance(old, dict) and old.get("rw") is False:
                regressions.setdefault(
                    "S4",
                    {"isolated_by": src, "weakened_by": pss.winning_source, "field": "skills_store"},
                )
                break


def _scalar_regression(epm: EPM, regressions: dict, field_name: str, cls: str, pred) -> None:
    p = epm.provenance.get(field_name)
    if p is None or not p.overridden_sources:
        return
    for src, old in p.overridden_sources:
        if pred(old, p.value):
            regressions.setdefault(
                cls, {"isolated_by": src, "weakened_by": p.winning_source, "field": field_name}
            )
            return
