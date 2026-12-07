"""Effective Posture Model (SPEC §2) and the per-source ``Layer``.

Two data structures live here:

* ``Layer`` — the partial posture a single parsed source file contributes, with
  the locator (dotted path into that file) for every field it sets. Parsers
  produce ``Layer`` objects; they never produce an EPM directly.
* ``EPM`` — the composed, format-independent record the checks (S1–S5) run
  against. Every field carries provenance: which source set the winning value
  and which sources were overridden. Checks read the EPM only, never the raw
  files, so they are format-independent and testable.

The composition engine (``composition.py``) is the only thing that turns a list
of ``Layer`` objects into an ``EPM``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Optional

# Capabilities that, if added, collapse the isolation boundary (SPEC §1 S5).
DANGEROUS_CAPS = (
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_READ_SEARCH",
    "BPF",
    "SYS_BOOT",
    "SYS_RAWIO",
)

# Host paths that are credential stores (SPEC §1 S2). Matched by suffix against
# a normalised source path so "/home/me/.aws" and "~/.aws" both hit.
CREDENTIAL_PATH_SUFFIXES = (
    "/.aws",
    "/.ssh",
    "/.docker/config.json",
    "/.docker",
    "/.npmrc",
    "/.git-credentials",
    "/.kube/config",
    "/.kube",
    "/.config/gcloud",
    "/.gnupg",
)

# Secret-naming suffixes for an env key (SPEC §2 env.looks_secretish).
# Structural only — IsoCheck never inspects the value (D-11, SPEC §1 S2).
#
# Rule (D-19): a key looks secretish only when its LAST name component is a
# secret noun. The upper-cased key is split into components at any run of
# non-alphanumerics (`_`, `-`, `.`). Then either:
#   * the key ends with a multi-word suffix below joined by `_`
#     (`OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`), or
#   * the last component ENDS WITH a one-word suffix below (`GITHUB_TOKEN`,
#     `REGISTRY_AUTH`, run-together `NPMTOKEN`, camelCase `githubToken`).
# A secret word that is not the last component only qualifies the variable:
# `MAX_TOKENS` (a count), `TOKEN_TTL_SECONDS` (a duration), `GIT_AUTHOR_NAME`,
# `OAUTH_REDIRECT_URL` do not look secretish. Every key this rule flags was
# also flagged by the Phase 1 raw-substring rule it replaces, so the change only
# narrows (GATE2-FIX-REPORT §2).
SECRET_NAME_SUFFIXES = (
    "SECRET",
    "SECRETS",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "APIKEY",
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "SECRET_KEY",
    "SESSION_KEY",
    "CREDENTIAL",
    "CREDENTIALS",
    "AUTH",
)


@dataclass
class FieldProvenance:
    """Where a single EPM field's winning value came from.

    ``overridden_sources`` is the ordered list of lower-precedence (source,
    value) pairs this field replaced during composition — this is what lets a
    finding name the file where isolation was lost.
    """

    value: Any
    winning_source: Optional[str]
    locator: Optional[str]
    overridden_sources: list[tuple[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "value": self.value,
            "winning_source": self.winning_source,
            "locator": self.locator,
            "overridden_sources": [
                {"source": s, "value": v} for s, v in self.overridden_sources
            ],
        }


@dataclass
class Layer:
    """The partial posture one parsed source contributes.

    ``None`` on a scalar field means "this layer does not speak to that field"
    (so it neither sets nor overrides it). Sequence fields default to empty and
    are appended across layers. ``locators`` maps an EPM field name to the
    dotted locator inside this source.
    """

    path: str
    format: str  # "compose" | "dockerfile" | "devcontainer" | "vendor"
    sha256: str

    # --- scalar fields (None = unset in this layer) ---
    privileged: Optional[bool] = None
    user: Optional[dict] = None  # {"uid": str|None, "is_root": bool, "has_sudo": bool}
    net_namespace: Optional[str] = None  # "host" | "private"
    pid_namespace: Optional[str] = None  # "host" | "private"
    ipc_namespace: Optional[str] = None
    uts_namespace: Optional[str] = None
    seccomp: Optional[str] = None  # "default" | "unconfined" | "<profile>"
    apparmor: Optional[str] = None
    egress: Optional[dict] = None  # {"mode","allow","dns_controlled"}
    docker_sock: Optional[bool] = None
    skills_store: Optional[dict] = None  # {"mounted": bool, "rw": bool}
    read_only_rootfs: Optional[bool] = None
    allow_priv_escalation: Optional[bool] = None
    vendor: Optional[dict] = None  # {"name","snapshot_id"} once bound

    # --- sequence fields (appended across layers) ---
    cap_add: list[str] = field(default_factory=list)
    cap_drop: list[str] = field(default_factory=list)
    mounts: list[dict] = field(default_factory=list)
    volumes: list[dict] = field(default_factory=list)
    env: list[dict] = field(default_factory=list)
    claims: list[dict] = field(default_factory=list)

    # locator strings keyed by EPM field name, e.g. "privileged" ->
    # "services.agent.privileged"
    locators: dict[str, str] = field(default_factory=dict)

    # vendor name requested via an x-isocheck hint, resolved to a snapshot by
    # the composition engine (kept distinct from a fully-bound ``vendor``).
    vendor_hint: Optional[str] = None

    # --- SPEC §1 Amendment A1 (D-14..D-16) ---
    # devcontainer lifecycle commands that invoke a firewall-like command:
    # [{"hook", "command", "locator"}]
    lifecycle_firewall: list[dict] = field(default_factory=list)
    # devcontainer Feature ids (keys of "features")
    features: list[str] = field(default_factory=list)
    # Dockerfile final-stage NOPASSWD sudo grants: [{"commands": [...], "locator"}]
    sudo_grants: list[dict] = field(default_factory=list)
    # True when the final stage copies a sudoers file IsoCheck cannot see
    sudo_unknown: Optional[bool] = None
    # Dockerfile final-stage base image (FROM, stage aliases resolved)
    base_image: Optional[str] = None

    # --- Compose networks, resolved across files by the composition engine
    # (GATE2-FIX2-REPORT §3). Top-level `networks:` entries that state
    # `internal` explicitly: {name: bool}. Top-level mappings merge across -f
    # files, so a higher file can redefine `internal` without touching the
    # service.
    compose_network_internal: dict[str, bool] = field(default_factory=dict)
    # Networks the analyzed service attaches to in THIS file (None = the file
    # does not speak to the service's networks; network_mode takes over).
    compose_service_networks: Optional[list[str]] = None
    # True when this file sets the service's `network_mode` (egress is then
    # decided by network_mode, not by network definitions).
    compose_network_mode: bool = False

    # Locators, in THIS file, of a read-only root filesystem declared by a
    # same-file `extends` base and replaced with writable by the extending
    # service (folded into one layer, so absent from provenance).
    # (GATE2-FIX3-REPORT §5)
    read_only_rootfs_claims: list[str] = field(default_factory=list)


@dataclass
class EPM:
    """The composed effective posture. Checks read this and nothing else."""

    sources: list[dict] = field(default_factory=list)  # [{path,format,sha256}]
    user: dict = field(default_factory=lambda: {"uid": None, "is_root": False, "has_sudo": False})
    privileged: bool = False
    capabilities: dict = field(default_factory=lambda: {"add": [], "drop": []})
    namespaces: dict = field(
        default_factory=lambda: {"pid": None, "ipc": None, "network": None, "uts": None}
    )
    seccomp: Optional[str] = None
    apparmor: Optional[str] = None
    mounts: list[dict] = field(default_factory=list)
    volumes: list[dict] = field(default_factory=list)
    env: list[dict] = field(default_factory=list)
    egress: dict = field(
        default_factory=lambda: {"mode": "unset", "allow": [], "dns_controlled": False}
    )
    docker_sock: bool = False
    skills_store: dict = field(default_factory=lambda: {"mounted": False, "rw": False})
    read_only_rootfs: Optional[bool] = None
    allow_priv_escalation: Optional[bool] = None
    claims: list[dict] = field(default_factory=list)
    vendor: Optional[dict] = None  # {"name","snapshot_id"} | None

    # --- SPEC §1 Amendment A1 (D-14..D-16) ---
    egress_enforcers: list[dict] = field(default_factory=list)  # lifecycle firewall cmds
    features: list[str] = field(default_factory=list)
    sudo_grants: list[dict] = field(default_factory=list)
    sudo_unknown: bool = False
    base_image: Optional[str] = None

    # In-file read-only claims (Layer.read_only_rootfs_claims): [{source, locator}]
    read_only_rootfs_claims: list[dict] = field(default_factory=list)

    # per-field provenance, keyed by EPM field name
    provenance: dict[str, FieldProvenance] = field(default_factory=dict)

    # unresolved references (e.g. an override file named but not supplied) ->
    # forces INDETERMINATE where it matters.
    unresolved: list[dict] = field(default_factory=list)

    def summary(self) -> dict:
        """A deterministic, JSON-safe EPM summary for the report body."""
        return {
            "sources": self.sources,
            "user": self.user,
            "privileged": self.privileged,
            "capabilities": {
                "add": sorted(self.capabilities["add"]),
                "drop": sorted(self.capabilities["drop"]),
            },
            "namespaces": self.namespaces,
            "seccomp": self.seccomp,
            "apparmor": self.apparmor,
            "mounts": self.mounts,
            "volumes": self.volumes,
            "env": self.env,
            "egress": {
                "mode": self.egress["mode"],
                "allow": sorted(self.egress.get("allow", [])),
                "dns_controlled": self.egress.get("dns_controlled", False),
            },
            "docker_sock": self.docker_sock,
            "skills_store": self.skills_store,
            "read_only_rootfs": self.read_only_rootfs,
            "allow_priv_escalation": self.allow_priv_escalation,
            "claims": self.claims,
            "vendor": self.vendor,
            "egress_enforcers": self.egress_enforcers,
        }


def looks_secretish(key: str) -> bool:
    k = key.upper()
    comps = [c for c in re.split(r"[^A-Z0-9]+", k) if c]
    if not comps:
        return False
    for suf in SECRET_NAME_SUFFIXES:
        if "_" in suf:
            if k == suf or k.endswith("_" + suf):
                return True
        elif comps[-1].endswith(suf):
            return True
    return False


def is_credential_path(source_path: str) -> bool:
    if not source_path:
        return False
    p = source_path.rstrip("/")
    # normalise a leading ~ so "~/.aws" matches "/.aws"
    norm = p
    if norm.startswith("~"):
        norm = norm[1:]
    return any(norm.endswith(suf) for suf in CREDENTIAL_PATH_SUFFIXES)


def is_dangerous_cap(cap: str) -> bool:
    c = cap.upper().replace("CAP_", "")
    return c in DANGEROUS_CAPS


# --------------------------------------------------------------------------- #
# SPEC §1 Amendment A1 helpers (D-14, D-16)

# A firewall-like command token (SPEC §1 S3 A1). Matched against lifecycle
# commands and sudo-grant command specs; the script content is never read.
_FIREWALL_RE = re.compile(
    r"firewall|(?<![\w-])(?:iptables|ip6tables|nft|nftables|ufw|ipset)(?![\w-])",
    re.IGNORECASE,
)

# Base images that ship passwordless sudo for the default user (SPEC §1 S5 A1 iv).
_SUDO_BASE_PREFIXES = (
    "mcr.microsoft.com/devcontainers/",
    "mcr.microsoft.com/vscode/devcontainers/",
)
_FIREWALL_CAPS = ("NET_ADMIN", "NET_RAW")


# E-1 (DECISIONS D-24): the six tool names also count inside a compound word.
_FIREWALL_TOOLS = frozenset(("iptables", "ip6tables", "nft", "nftables", "ufw", "ipset"))
_SIMPLE_CMD_SPLIT_RE = re.compile(r"&&|\|\||[;|\n]")
_SUBWORD_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PACKAGE_MANAGERS = frozenset((
    "apt", "apt-get", "apk", "dnf", "yum", "microdnf", "zypper",
    "pip", "pip3", "pipx", "uv", "npm", "pnpm", "yarn", "brew", "gem",
    "cargo", "go", "conda", "mamba",
))
_INSTALL_VERBS = frozenset(("install", "add", "i"))


def _last_path_component(word: str) -> str:
    return word.rsplit("/", 1)[-1]


def _is_package_install(words: list[str]) -> bool:
    """A simple command that installs packages: the command word (after
    ``sudo`` and its ``-`` options, ``env`` and ``NAME=value`` words) is a
    package manager and one of the first two following non-option words is
    ``install``, ``add`` or ``i``."""
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        if w == "sudo":
            i += 1
            while i < n and words[i].startswith("-"):
                i += 1
        elif w == "env" or _ASSIGNMENT_RE.match(w):
            i += 1
        else:
            break
    if i >= n or _last_path_component(words[i]) not in _PACKAGE_MANAGERS:
        return False
    operands = [w for w in words[i + 1:] if not w.startswith("-")][:2]
    return any(w in _INSTALL_VERBS for w in operands)


def _compound_firewall_word(text: str) -> bool:
    """(B) of E-1: a sub-word (split at non-alphanumerics) of a word's last
    path component equals one of the six tool names. Package-install simple
    commands are not counted here. Nested commands (``bash -c "…"``, shell
    functions, ``xargs``) are not parsed; their words are seen as words."""
    for simple in _SIMPLE_CMD_SPLIT_RE.split(text):
        words = [w.replace('"', "").replace("'", "") for w in simple.split()]
        words = [w for w in words if w]
        if not words or _is_package_install(words):
            continue
        for w in words:
            for part in _SUBWORD_SPLIT_RE.split(_last_path_component(w)):
                if part.lower() in _FIREWALL_TOOLS:
                    return True
    return False


def is_firewall_command(text: str) -> bool:
    """SPEC §1 S3 A1 firewall-like command token. (A) the original match is
    kept unchanged (every earlier match still matches); (B) compound names
    such as ``iptables-apply-agent`` or ``ipset-allowlist.sh`` also match
    (DECISIONS D-24, E-1)."""
    if not text:
        return False
    return bool(_FIREWALL_RE.search(text)) or _compound_firewall_word(text)


def firewall_cap_exemption(epm: "EPM") -> Optional[list[str]]:
    """Return the evidence list when NET_ADMIN/NET_RAW are granted for an
    in-container egress firewall under all four SPEC §1 S5 A1 conditions;
    ``None`` when any condition fails or cannot be established (D-16)."""
    if not epm.egress_enforcers:
        return None  # (i)
    if epm.user.get("is_root"):
        return None  # (ii)
    if epm.sudo_unknown or not epm.sudo_grants:
        return None  # (iii) no visible grant, or an unseen sudoers file
    for g in epm.sudo_grants:
        cmds = g.get("commands") or []
        if not cmds or any(c.strip().upper() == "ALL" or not is_firewall_command(c) for c in cmds):
            return None  # (iii) a grant beyond the firewall script
    base = (epm.base_image or "").lower()
    if any(base.startswith(p) for p in _SUDO_BASE_PREFIXES):
        return None  # (iv)
    if any("common-utils" in f.lower() for f in epm.features):
        return None  # (iv)
    e = epm.egress_enforcers[0]
    return [
        f"egress firewall run by {e['hook']}: {e['command']}",
        "runtime user is non-root",
        "every visible NOPASSWD sudo grant names a firewall command: "
        + "; ".join(", ".join(g["commands"]) for g in epm.sudo_grants),
    ]


def is_firewall_cap(cap: str) -> bool:
    return cap.upper().replace("CAP_", "") in _FIREWALL_CAPS
