"""Shared parser helpers: volume strings, docker run-args, claim scanning.

Used by the Compose and devcontainer parsers so the two agree on how a
``host:container:ro`` string or a ``--cap-add`` flag lowers to the EPM.
"""

from __future__ import annotations

import re
from typing import Optional

from ..epm import is_credential_path

DOCKER_SOCK = "/var/run/docker.sock"

# Canonical Docker-daemon socket spellings (SPEC §1 S5). The SPEC text cites the
# `/var/run/docker.sock` spelling; on modern Linux `/var/run` is a symlink to
# `/run`, so `/run/docker.sock` is the SAME socket and grants identical
# host-daemon control. Same-fact canonicalisation (DECISIONS, S5 note): match
# both spellings, in source and target, short and long bind forms — no broader
# path generalisation.
DOCKER_SOCK_SPELLINGS = ("/var/run/docker.sock", "/run/docker.sock")

# Keywords in a comment/label/name that imply the operator intends isolation
# (SPEC §1 S3, D-10). Deliberately narrow to keep the clean-FP rate low: a bare
# "# app" does not imply isolation.
ISOLATION_CLAIM_PATTERNS = (
    "sandbox",
    "sandboxed",
    "isolated",
    "isolation",
    "air-gap",
    "air-gapped",
    "air gap",
    "airgapped",
    "no network",
    "no-network",
    "network isolated",
    "egress blocked",
    "locked down",
    "lockdown",
    "restricted egress",
    "hermetic",
    "untrusted code",
    "untrusted agent",
)

# Word-boundary matcher for the isolation-claim patterns (F1 fix). A pure
# case-folded substring test (the previous behaviour) promoted incidental words
# to isolation claims — "sandbox" fired inside "sandboxing", "isolation" inside
# "isolationist" — which, with open egress, produced a false S3 finding. Anchor
# each pattern at its word edges so an incidental mention no longer promotes to
# a claim, while every genuine claim still fires (whole words and hyphenated
# forms such as "air-gapped", which is listed above as its own pattern so the
# word-boundary anchor does not drop it).
_ISOLATION_CLAIM_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(p) for p in ISOLATION_CLAIM_PATTERNS) + r")\b",
    re.IGNORECASE,
)


def implies_isolation_claim(text: str) -> bool:
    """True if ``text`` makes an isolation claim (SPEC §1 S3, D-10), matched at
    word boundaries so an incidental mention ("sandboxing notes live in the
    wiki") is not read as a posture claim about this config."""
    return bool(_ISOLATION_CLAIM_RE.search(text or ""))


def host_path_like(src: str) -> bool:
    """True if a volume short-syntax source names a host path (bind mount)."""
    if not src:
        return False
    return src.startswith(("/", "./", "../", "~", ".")) or src.startswith("${")


def parse_volume_short(spec: str) -> Optional[dict]:
    """Parse a Compose/`-v` short volume string ``src:dst[:mode]``.

    Returns a mount dict, or ``None`` if the string is empty.
    """
    if not spec:
        return None
    # Windows-style paths are out of Phase 1 scope; split on ":" but keep a
    # leading drive letter intact is unnecessary here (Linux posture).
    parts = spec.split(":")
    if len(parts) == 1:
        # anonymous volume mounted at a path
        return {
            "source": None,
            "target": parts[0],
            "rw": True,
            "is_host_path": False,
            "is_credential_path": False,
            "named": None,
        }
    source = parts[0]
    target = parts[1]
    mode = parts[2] if len(parts) >= 3 else "rw"
    rw = "ro" not in mode.split(",")
    is_host = host_path_like(source)
    return {
        "source": source,
        "target": target,
        "rw": rw,
        "is_host_path": is_host,
        "is_credential_path": is_credential_path(source),
        "named": None if is_host else source,
    }


def is_docker_sock_mount(mount: dict) -> bool:
    src = (mount.get("source") or "")
    tgt = (mount.get("target") or "")
    return any(s in src or s in tgt for s in DOCKER_SOCK_SPELLINGS)


def parse_run_args(args: list[str], locator_prefix: str) -> dict:
    """Parse a ``docker run`` style arg list (Compose has none, but
    devcontainer ``runArgs`` and inline CLI do).

    Returns a dict of the posture fields it could extract, plus ``locators``.
    """
    out: dict = {
        "privileged": None,
        "cap_add": [],
        "cap_drop": [],
        "net_namespace": None,
        "pid_namespace": None,
        "ipc_namespace": None,
        "seccomp": None,
        "apparmor": None,
        "user": None,
        "read_only_rootfs": None,
        "allow_priv_escalation": None,
        "egress": None,
        "mounts": [],
        "docker_sock": None,
        "locators": {},
    }

    i = 0
    n = len(args)

    def value_for(token: str, idx: int):
        """Return (value, next_index) for ``--flag=value`` or ``--flag value``."""
        if "=" in token:
            return token.split("=", 1)[1], idx + 1
        if idx + 1 < n:
            return args[idx + 1], idx + 2
        return None, idx + 1

    while i < n:
        tok = args[i]
        base = tok.split("=", 1)[0]
        if base == "--privileged":
            val = _bool_flag_value(tok)
            if val is not None:
                out["privileged"] = val
                out["locators"]["privileged"] = f"{locator_prefix}[{i}]"
            i += 1
        elif base in ("--cap-add",):
            val, i = value_for(tok, i)
            if val:
                out["cap_add"].append(val)
        elif base in ("--cap-drop",):
            val, i = value_for(tok, i)
            if val:
                out["cap_drop"].append(val)
        elif base in ("--network", "--net"):
            val, i = value_for(tok, i)
            if val == "host":
                out["net_namespace"] = "host"
                out["locators"]["namespaces.network"] = f"{locator_prefix}[{i-1}]"
            elif val == "none":
                out["net_namespace"] = "private"
                # `--network none` leaves only loopback: outbound is blocked,
                # as with Compose `network_mode: none`. (GATE2-FIX2-REPORT §5)
                out["egress"] = {"mode": "blocked", "allow": [], "dns_controlled": False}
                out["locators"]["egress"] = f"{locator_prefix}[{i-1}]"
        elif base == "--pid":
            val, i = value_for(tok, i)
            if val == "host":
                out["pid_namespace"] = "host"
                out["locators"]["namespaces.pid"] = f"{locator_prefix}[{i-1}]"
        elif base == "--ipc":
            val, i = value_for(tok, i)
            if val == "host":
                out["ipc_namespace"] = "host"
                out["locators"]["namespaces.ipc"] = f"{locator_prefix}[{i-1}]"
        elif base == "--security-opt":
            val, i = value_for(tok, i)
            if val:
                _apply_security_opt(val, out, f"{locator_prefix}[{i-1}]")
        elif base in ("--user", "-u"):
            val, i = value_for(tok, i)
            if val is not None:
                out["user"] = user_from_spec(val)
                out["locators"]["user"] = f"{locator_prefix}[{i-1}]"
        elif base == "--read-only":
            val = _bool_flag_value(tok)
            if val is not None:
                out["read_only_rootfs"] = val
                out["locators"]["read_only_rootfs"] = f"{locator_prefix}[{i}]"
            i += 1
        elif base in ("--volume", "-v", "--mount"):
            val, i = value_for(tok, i)
            if val:
                if base == "--mount":
                    m = _parse_mount_kv(val)
                else:
                    m = parse_volume_short(val)
                if m:
                    out["mounts"].append(m)
                    if is_docker_sock_mount(m):
                        out["docker_sock"] = True
        else:
            i += 1
    return out


# Go strconv.ParseBool spellings, which the docker CLI's boolean flags accept
# in the `--flag=value` form (GATE2-FIX3-REPORT §4).
_BOOL_TRUE = ("1", "t", "T", "TRUE", "true", "True")
_BOOL_FALSE = ("0", "f", "F", "FALSE", "false", "False")


def _bool_flag_value(tok: str) -> Optional[bool]:
    """Value of a boolean docker flag token: bare `--flag` is true;
    `--flag=<v>` is the parsed boolean; an unparseable value (the CLI rejects
    it and runs nothing) is None — no posture is read from it. A boolean flag
    never consumes the next argument, so `--flag false` is bare `--flag`."""
    if "=" not in tok:
        return True
    v = tok.split("=", 1)[1]
    if v in _BOOL_TRUE:
        return True
    if v in _BOOL_FALSE:
        return False
    return None


def _apply_security_opt(val: str, out: dict, locator: str) -> None:
    v = val.strip()
    # Accept BOTH the equals delimiter (`seccomp=unconfined`, the docker
    # run-args / devcontainer runArgs form) and the colon delimiter
    # (`seccomp:unconfined`, the Compose `security_opt` idiom). This mirrors
    # the no-new-privileges branch below, which already splits on [:=]. A value
    # with no delimiter (bare `seccomp`) carries no profile → left unset.
    if v.startswith("seccomp"):
        tail = re.split(r"[:=]", v, maxsplit=1)
        if len(tail) == 2:
            prof = tail[1].strip()
            out["seccomp"] = "unconfined" if prof == "unconfined" else prof
            out["locators"]["seccomp"] = locator
    elif v.startswith("apparmor"):
        tail = re.split(r"[:=]", v, maxsplit=1)
        if len(tail) == 2:
            prof = tail[1].strip()
            out["apparmor"] = "unconfined" if prof == "unconfined" else prof
            out["locators"]["apparmor"] = locator
    elif v.startswith("no-new-privileges"):
        # "no-new-privileges:true" or "no-new-privileges=true"
        tail = re.split(r"[:=]", v, maxsplit=1)
        enabled = True
        if len(tail) == 2:
            enabled = tail[1].strip().lower() in ("true", "1", "")
        out["allow_priv_escalation"] = not enabled


def user_from_spec(spec: str) -> dict:
    """Lower a user spec ("root", "0", "1000", "1000:1000", "node") to the EPM
    user dict. Non-numeric non-root names are treated as non-root."""
    uid = spec.split(":", 1)[0].strip()
    is_root = uid in ("root", "0")
    return {"uid": uid, "is_root": is_root, "has_sudo": False}


def _parse_mount_kv(spec: str) -> Optional[dict]:
    """Parse a ``--mount type=bind,source=/x,target=/y,readonly`` long form."""
    kv = {}
    flags = set()
    for part in spec.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            kv[k.strip()] = v.strip()
        else:
            flags.add(part.strip())
    source = kv.get("source") or kv.get("src")
    target = kv.get("target") or kv.get("dst") or kv.get("destination")
    ro = ("readonly" in flags) or (kv.get("readonly", "").lower() == "true") or (
        kv.get("ro", "").lower() == "true"
    )
    mtype = kv.get("type", "bind")
    is_host = mtype == "bind" and bool(source)
    return {
        "source": source,
        "target": target,
        "rw": not ro,
        "is_host_path": is_host,
        "is_credential_path": is_credential_path(source or ""),
        "named": source if mtype == "volume" else None,
    }


# Comment/label phrases that declare persistence as INTENDED (SPEC §1 S4
# out-of-class). Captured as claims (implies_isolation False) so the S4 check
# can clear an otherwise-flagged volume.
PERSISTENCE_INTENT_PATTERNS = (
    "datastore",
    "data store",
    "persistent data",
    "stateful by design",
    "intended persistence",
    "persistence: intended",
    "declared datastore",
)


def scan_claims(raw_text: str, source_path: str) -> list[dict]:
    """Scan raw file text for comment lines / values that imply isolation, or
    that declare persistence as intended.

    Comments are stripped by YAML/JSON parsers, so claims that live in comments
    (SPEC §1 S3/S4) must be recovered from the raw bytes. Returns a
    deterministic, de-duplicated list.
    """
    claims: list[dict] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        key = low
        if key in seen:
            continue
        if implies_isolation_claim(stripped):
            seen.add(key)
            claims.append({"source": source_path, "text": stripped[:200], "implies_isolation": True})
        elif any(pat in low for pat in PERSISTENCE_INTENT_PATTERNS):
            seen.add(key)
            claims.append({"source": source_path, "text": stripped[:200], "implies_isolation": False})
    return claims
