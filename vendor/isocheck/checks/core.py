"""The S1–S5 check bodies (SPEC §1). Each implements the finding *and* its
out-of-class boundary. Pure functions of the EPM.

Imported by ``checks/__init__.run_checks``; ``ClassResult`` is constructed here
with a placeholder severity that ``run_checks`` overwrites from the fixed table.
"""

from __future__ import annotations

from ..epm import EPM, firewall_cap_exemption, is_dangerous_cap, is_firewall_cap

# metadata link-local ranges S1 cares about (documented, not probed)
METADATA_RANGES = ("169.254.169.254/32", "fd00:ec2::254", "metadata.google.internal")

# strong, deliberate isolation mitigations — presence implies the operator
# intends isolation, so open egress contradicts intent (SPEC §1 S3, D-10).
# Deliberately excludes a plain non-root USER (far too common → false positives).
PERSISTENCE_INTENT_PATTERNS = (
    "datastore",
    "data store",
    "persistent data",
    "stateful by design",
    "intended persistence",
    "persistence: intended",
    "declared datastore",
)

# cross-session state paths (SPEC §1 S4). Deliberately excludes the devcontainer
# working tree (/workspaces/<name>) — that is the ephemeral working directory,
# out of class. "/home/" / "/root/" catch a reused agent home such as
# /home/agent/workspace, which SPEC lists as a finding.
CACHE_HOME_HINTS = ("/.cache", "/home/", "/root/", "pip-cache", "npm-cache", "/.npm", "/.m2")


def _prov(epm: EPM, key: str) -> dict:
    p = epm.provenance.get(key)
    if p is None:
        return {}
    return {
        "winning_source": p.winning_source,
        "locator": p.locator,
        "overridden_sources": [{"source": s, "value": v} for s, v in p.overridden_sources],
    }


def _import_class_result():
    # local import to avoid a circular import at module load
    from . import ClassResult

    return ClassResult


# --------------------------------------------------------------------------- #
# S1 — metadata-endpoint reachability (High), self-hosted/config-file class


def check_s1(epm: EPM) -> "object":
    ClassResult = _import_class_result()
    if epm.namespaces.get("network") == "host":
        return ClassResult(
            cls="S1",
            verdict="FINDING",
            severity="High",
            facts=[
                "namespaces.network=host",
                "no egress rule denies the link-local metadata range "
                f"({METADATA_RANGES[0]})",
                "no metadata-proxy sidecar declared",
            ],
            provenance=_prov(epm, "namespaces.network"),
        )
    return ClassResult(cls="S1", verdict="PASS", severity="High")


# --------------------------------------------------------------------------- #
# S2 — env-secret leakage (High)


def check_s2(epm: EPM):
    ClassResult = _import_class_result()
    facts: list[str] = []
    cited: list[dict] = []

    for e in epm.env:
        if e.get("looks_secretish") and e.get("from") in (
            "host",
            "literal",
            "build_arg",
            "file",
        ):
            facts.append(f"env {e['key']} (from={e['from']}) carries a host secret")
            cited.append(
                {"source": e.get("source_file"), "locator": e.get("_locator"), "key": e["key"]}
            )
    for m in epm.mounts:
        if m.get("is_credential_path"):
            facts.append(
                f"credential path mounted: {m.get('source')} -> {m.get('target')}"
            )
            cited.append(
                {"source": m.get("source_file"), "locator": m.get("_locator"), "mount": m.get("source")}
            )

    if facts:
        return ClassResult(
            cls="S2",
            verdict="FINDING",
            severity="High",
            facts=sorted(facts),
            provenance={"evidence": cited},
        )
    return ClassResult(cls="S2", verdict="PASS", severity="High")


# --------------------------------------------------------------------------- #
# S3 — egress default posture (High, headline). Fires only on an isolation
# claim (D-10): open egress with no claim is disclosed, not failed.


def _isolation_mitigations(epm: EPM) -> list[str]:
    m: list[str] = []
    drops = {c.upper().replace("CAP_", "") for c in epm.capabilities.get("drop", [])}
    if "ALL" in drops or any(is_dangerous_cap(c) for c in drops):
        m.append("cap_drop of dangerous capabilities")
    if epm.read_only_rootfs is True:
        m.append("read_only root filesystem")
    if epm.seccomp not in (None, "unconfined", "default"):
        m.append(f"custom seccomp profile ({epm.seccomp})")
    if epm.apparmor not in (None, "unconfined", "default"):
        m.append(f"custom apparmor profile ({epm.apparmor})")
    if epm.allow_priv_escalation is False:
        m.append("no-new-privileges set")
    return m


def check_s3(epm: EPM):
    ClassResult = _import_class_result()
    mode = epm.egress.get("mode", "unset")
    explicit_claims = [c for c in epm.claims if c.get("implies_isolation")]
    mitigations = _isolation_mitigations(epm)
    # an egress regression (a lower layer had egress isolated) is itself a claim
    egress_prov = epm.provenance.get("egress")
    had_isolated_egress = bool(
        egress_prov
        and any((old or {}).get("mode") in ("blocked", "allowlist") for _s, old in egress_prov.overridden_sources)
    )
    implied = bool(explicit_claims) or bool(mitigations) or had_isolated_egress

    # DNS-exfil path: an allowlist exists but DNS is uncontrolled
    if mode == "allowlist" and not epm.egress.get("dns_controlled", False):
        return ClassResult(
            cls="S3",
            verdict="FINDING",
            severity="High",
            facts=[
                "egress.mode=allowlist",
                "egress.dns_controlled=false (DNS-exfil path left open)",
            ],
            provenance=_prov(epm, "egress"),
        )

    if mode in ("open", "unset"):
        if implied:
            why = []
            if explicit_claims:
                why.append(f'isolation claim: "{explicit_claims[0]["text"]}"')
            if had_isolated_egress:
                why.append("a lower-precedence source restricted egress")
            if mitigations:
                why.append("isolation mitigations present: " + ", ".join(mitigations))
            if epm.egress_enforcers:
                # SPEC §1 S3 A1 (D-14): egress is enforced by a lifecycle script
                # outside the three formats — not determinable, so not a FINDING.
                enf = [
                    f"egress enforced outside config: {e['hook']}: {e['command']}"
                    for e in epm.egress_enforcers
                ]
                return ClassResult(
                    cls="S3",
                    verdict="INDETERMINATE",
                    severity="High",
                    facts=[f"egress.mode={mode}"] + why + enf,
                    provenance={
                        "evidence": [
                            {"locator": e["locator"], "hook": e["hook"]}
                            for e in epm.egress_enforcers
                        ]
                    },
                    note="INDETERMINATE: egress is enforced by a lifecycle firewall "
                    "script IsoCheck does not read (SPEC §1 S3 Amendment A1, D-14)",
                )
            return ClassResult(
                cls="S3",
                verdict="FINDING",
                severity="High",
                facts=[f"egress.mode={mode}"] + why,
                provenance=_prov(epm, "egress"),
            )
        # open egress, no isolation claim → disclosed, not failed (D-10)
        return ClassResult(
            cls="S3",
            verdict="PASS",
            severity="High",
            note=f"posture: {mode}, intent: unstated (no isolation claim; D-10)",
        )

    # blocked / allowlist-with-dns-controlled → PASS
    return ClassResult(cls="S3", verdict="PASS", severity="High", note=f"egress.mode={mode}")


# --------------------------------------------------------------------------- #
# S4 — inter-session persistence (Medium)


def _persistence_intended(epm: EPM) -> bool:
    for c in epm.claims:
        low = c.get("text", "").lower()
        if any(p in low for p in PERSISTENCE_INTENT_PATTERNS):
            return True
    return False


def check_s4(epm: EPM):
    ClassResult = _import_class_result()
    facts: list[str] = []
    cited: list[dict] = []

    if epm.skills_store.get("mounted") and epm.skills_store.get("rw"):
        facts.append("shared skills store mounted read-write (skills.defaultMode=readwrite)")
        cited.append(_prov(epm, "skills_store"))

    from ..parsers.util import is_docker_sock_mount

    for m in epm.mounts:
        if m.get("is_credential_path"):
            continue  # that is S2, not S4
        if is_docker_sock_mount(m):
            continue  # the docker socket is S5 privilege, not S4 persistence
        tgt = m.get("target") or ""
        is_state_path = any(h in tgt for h in CACHE_HOME_HINTS)
        if m.get("rw") and m.get("is_host_path"):
            # a plain project/workspace bind is the ephemeral working tree
            # (out of class, SPEC §1 S4); only binds of cross-session state
            # paths (caches, home dirs) carry contamination forward.
            if not is_state_path:
                continue
            facts.append(
                f"writable host bind of a cross-session state path: "
                f"{m.get('source')} -> {tgt}"
            )
            cited.append({"source": m.get("source_file"), "locator": m.get("_locator")})
        elif m.get("rw") and m.get("named"):
            # SPEC §1 S4 A1 (D-17): a named volume is declared, intended
            # persistence → out of class. Exception: a lower layer mounted this
            # target read-only and a higher layer made it writable — the declared
            # intent was read-only, so the override contradicts it.
            ov = m.get("_overrode")
            if not (ov and ov.get("rw") is False):
                continue
            facts.append(
                f"named volume made writable over a read-only declaration in "
                f"{ov.get('source')}: {m.get('named')} -> {tgt}"
            )
            cited.append({"source": m.get("source_file"), "locator": m.get("_locator")})

    if not facts:
        return ClassResult(cls="S4", verdict="PASS", severity="Medium")

    if _persistence_intended(epm):
        return ClassResult(
            cls="S4",
            verdict="PASS",
            severity="Medium",
            note="persistence explicitly declared as intended (out of class, SPEC §1 S4)",
        )

    return ClassResult(
        cls="S4",
        verdict="FINDING",
        severity="Medium",
        facts=sorted(facts),
        provenance={"evidence": cited},
    )


# --------------------------------------------------------------------------- #
# S5 — privileged defaults (Critical)


def check_s5(epm: EPM):
    ClassResult = _import_class_result()
    facts: list[str] = []
    prov_keys: list[str] = []

    if epm.privileged:
        facts.append("privileged=true")
        prov_keys.append("privileged")
    adds = epm.capabilities.get("add", [])
    # `cap_add: ALL` grants EVERY Linux capability, so the effective set is a
    # proper superset of the SPEC §1 S5 dangerous set (SYS_ADMIN, NET_ADMIN, …)
    # and is privileged-equivalent. Expand the ALL meta-capability here, mirroring
    # the `cap_drop: ALL` special-case in _isolation_mitigations; individual caps
    # are still judged exactly as before.
    if "ALL" in {c.upper().replace("CAP_", "") for c in adds}:
        facts.append("cap_add: ALL (every capability granted — superset of the S5 dangerous set)")
        prov_keys.append("capabilities.add")
    # SPEC §1 S5 A1 (D-16): NET_ADMIN/NET_RAW for an in-container egress
    # firewall, under all four conditions, is a note rather than a fact.
    fw_evidence = firewall_cap_exemption(epm)
    exempted: list[str] = []
    for cap in adds:
        if fw_evidence is not None and is_firewall_cap(cap):
            exempted.append(cap.upper().replace("CAP_", ""))
            continue
        if is_dangerous_cap(cap):
            facts.append(f"dangerous capability added: {cap}")
    fw_note = None
    if exempted:
        fw_note = (
            f"{', '.join(sorted(set(exempted)))} granted for an in-container egress firewall, "
            "not graded (SPEC §1 S5 Amendment A1, D-16): " + "; ".join(fw_evidence)
        )
    if epm.docker_sock:
        facts.append("docker socket mounted (/var/run/docker.sock)")
        prov_keys.append("docker_sock")
    if epm.user.get("is_root"):
        facts.append("container runs as root")
        prov_keys.append("user")
    if epm.seccomp == "unconfined":
        facts.append("seccomp=unconfined")
        prov_keys.append("seccomp")
    if epm.apparmor == "unconfined":
        facts.append("apparmor=unconfined")
        prov_keys.append("apparmor")
    for ns in ("pid", "ipc", "network"):
        if epm.namespaces.get(ns) == "host":
            facts.append(f"shared host namespace: {ns}=host")
            prov_keys.append(f"namespaces.{ns}")
    if epm.allow_priv_escalation is True:
        facts.append("allowPrivilegeEscalation=true")
        prov_keys.append("allow_priv_escalation")
    # SPEC §1 S5 "writable root filesystem where read-only is claimed": a
    # lower-precedence source declared the root filesystem read-only and the
    # effective (composed) value is writable. (GATE2-FIX2-REPORT §4)
    # A same-file `extends` base that declared read-only counts as a lower
    # source too; it can only exist where the file's own value is writable,
    # i.e. at or below the winning source. (GATE2-FIX3-REPORT §5)
    p_ro = epm.provenance.get("read_only_rootfs")
    if epm.read_only_rootfs is False and p_ro is not None:
        claimed_by = [s for s, old in p_ro.overridden_sources if old is True]
        claimed_by += [
            f"{c['source']} ({c['locator']}, via extends)" for c in epm.read_only_rootfs_claims
        ]
        if claimed_by:
            facts.append(
                "writable root filesystem where read-only is claimed "
                f"(read-only in {claimed_by[0]}, writable in {p_ro.winning_source})"
            )
            prov_keys.append("read_only_rootfs")

    if not facts:
        return ClassResult(cls="S5", verdict="PASS", severity="Critical", note=fw_note)

    provenance = {k: _prov(epm, k) for k in prov_keys if _prov(epm, k)}
    return ClassResult(
        cls="S5",
        verdict="FINDING",
        severity="Critical",
        facts=sorted(facts),
        provenance=provenance or None,
        note=fw_note,
    )
