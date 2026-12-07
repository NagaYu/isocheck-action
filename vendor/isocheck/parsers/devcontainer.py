"""devcontainer.json parser → ``Layer`` + references (SPEC §2, §3).

devcontainer.json is JSONC (comments + trailing commas allowed). It carries S1
(host net), S4 (mounts), S5 (``privileged``/``runArgs``) and references to a
Compose file and/or Dockerfile that must be resolved and merged *underneath*
the inline devcontainer layer. Reference resolution is filesystem I/O and is
done by ``loader.py`` at the edge, not here — this parser only names the
references so the core stays pure.
"""

from __future__ import annotations

import json
import re
from typing import Optional

from ..determinism import sha256_text
from ..epm import Layer, is_firewall_command, looks_secretish
from .util import (
    is_docker_sock_mount,
    parse_run_args,
    parse_volume_short,
    user_from_spec,
)


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, respecting strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    str_q = ""
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == str_q:
                in_str = False
            i += 1
            continue
        if c in ('"', "'"):
            in_str = True
            str_q = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(c)
        i += 1
    cleaned = "".join(out)
    # remove trailing commas:  ,}  or  ,]
    import re as _re

    cleaned = _re.sub(r",(\s*[}\]])", r"\1", cleaned)
    return cleaned


def _env_from(value: str) -> str:
    if isinstance(value, str) and ("${localEnv:" in value or "${env:" in value):
        return "host"
    return "literal"


# `${containerEnv:NAME}` with no default (containers.dev json_reference,
# "Variables in devcontainer.json": the value of an existing variable inside
# the container; valid in remoteEnv). GATE2-FIX3-REPORT §2.
_CONTAINER_ENV_REF = re.compile(r"\$\{containerEnv:[^:}]+\}")


def _remote_env_from(value) -> str:
    """Like ``_env_from``, plus ``"container"`` for a remoteEnv value made only
    of `${containerEnv:NAME}` references: it re-exports a variable the
    container already has and brings no host value in, so it is not an S2
    input. A reference with a default (`${containerEnv:NAME:dflt}`) keeps the
    literal reading — the default is literal text written in the config."""
    if not isinstance(value, str):
        return _env_from("")
    src = _env_from(value)
    if src == "literal" and _CONTAINER_ENV_REF.search(value) and not _CONTAINER_ENV_REF.sub("", value).strip():
        return "container"
    return src


def parse_devcontainer(text: str, path: str) -> tuple[Layer, dict]:
    data = json.loads(strip_jsonc(text))
    layer = Layer(path=path, format="devcontainer", sha256=sha256_text(text))
    refs: dict = {"compose": [], "dockerfile": None, "service": None}

    # --- references ---
    dcf = data.get("dockerComposeFile")
    if isinstance(dcf, str):
        refs["compose"].append(dcf)
    elif isinstance(dcf, list):
        refs["compose"].extend([p for p in dcf if isinstance(p, str)])
    refs["service"] = data.get("service")

    build = data.get("build") or {}
    dockerfile = data.get("dockerFile") or build.get("dockerfile")
    if isinstance(dockerfile, str):
        refs["dockerfile"] = dockerfile

    # --- privileged (top-level, devcontainer schema) ---
    if isinstance(data.get("privileged"), bool):
        layer.privileged = data["privileged"]
        layer.locators["privileged"] = f"{path}:privileged"

    if isinstance(data.get("capAdd"), list):
        layer.cap_add.extend([str(c) for c in data["capAdd"]])
        layer.locators["capabilities.add"] = f"{path}:capAdd"

    # --- user ---
    ruser = data.get("remoteUser") or data.get("containerUser")
    if isinstance(ruser, str):
        layer.user = user_from_spec(ruser)
        layer.locators["user"] = f"{path}:remoteUser"

    # --- containerEnv ---
    cenv = data.get("containerEnv") or {}
    if isinstance(cenv, dict):
        for k, v in cenv.items():
            layer.env.append(
                {
                    "key": k,
                    "from": _env_from(v if isinstance(v, str) else ""),
                    "looks_secretish": looks_secretish(k),
                    "_locator": f"{path}:containerEnv.{k}",
                }
            )

    # --- remoteEnv (S2 input, owner decision; GATE2-FIX2-REPORT §2) ---
    # Variables the tool sets for the processes it starts in the container
    # (terminals, the agent, lifecycle commands): a `${localEnv:...}` value
    # carries a host variable in, exactly as containerEnv does. A null value
    # UNSETS the variable (containers.dev json_reference), so it is skipped.
    renv = data.get("remoteEnv") or {}
    if isinstance(renv, dict):
        for k, v in renv.items():
            if v is None:
                continue
            layer.env.append(
                {
                    "key": k,
                    "from": _remote_env_from(v),
                    "looks_secretish": looks_secretish(k),
                    "_locator": f"{path}:remoteEnv.{k}",
                }
            )

    # --- mounts (object or string form) ---
    for idx, m in enumerate(data.get("mounts") or []):
        mount = _parse_devcontainer_mount(m)
        if mount:
            mount["_locator"] = f"{path}:mounts[{idx}]"
            layer.mounts.append(mount)
            if is_docker_sock_mount(mount):
                layer.docker_sock = True
                layer.locators["docker_sock"] = f"{path}:mounts[{idx}]"

    # --- runArgs (highest-precedence inline docker run flags) ---
    # runArgs is an "Image or Dockerfile specific" property (containers.dev
    # json_reference); a devcontainer that uses dockerComposeFile runs the
    # container through Compose and does not apply it, so it adds no posture
    # there. Recorded as a non-isolation note so the omission is visible.
    # (GATE2-FIX3-REPORT §6)
    run_args = data.get("runArgs")
    if isinstance(run_args, list) and refs["compose"]:
        layer.claims.append(
            {
                "source": path,
                "text": "runArgs not applied: the config uses dockerComposeFile, and runArgs "
                "is an image/Dockerfile-only property (containers.dev json_reference)",
                "implies_isolation": False,
            }
        )
    elif isinstance(run_args, list):
        parsed = parse_run_args([str(a) for a in run_args], f"{path}:runArgs")
        _fold_run_args(layer, parsed)

    # --- securityOpt (general devcontainer.json property; "Cross-orchestrator
    # way to set container security options", containers.dev json_reference).
    # Same option grammar as `--security-opt`. runArgs stays the
    # highest-precedence inline source (SPEC §3), so securityOpt only fills a
    # field runArgs left unset. (GATE2-FIX-REPORT §3, h3-dc-s5-secopt-apparmor)
    sec_opt = data.get("securityOpt")
    if isinstance(sec_opt, str):
        sec_opt = [sec_opt]
    if isinstance(sec_opt, list):
        from .util import _apply_security_opt

        for idx, opt in enumerate(sec_opt):
            tmp: dict = {"locators": {}}
            _apply_security_opt(str(opt), tmp, f"{path}:securityOpt[{idx}]")
            for fld, lockey in (
                ("seccomp", "seccomp"),
                ("apparmor", "apparmor"),
                ("allow_priv_escalation", "allow_priv_escalation"),
            ):
                if tmp.get(fld) is not None and getattr(layer, fld) is None:
                    setattr(layer, fld, tmp[fld])
                    if lockey in tmp["locators"]:
                        layer.locators[lockey] = tmp["locators"][lockey]

    # --- lifecycle commands that run a firewall (SPEC §1 S3/S5 A1, D-14) ---
    # initializeCommand runs on the HOST, not in the sandbox, so it never counts.
    for hook in _LIFECYCLE_HOOKS:
        for cmd in _flatten_command(data.get(hook)):
            if is_firewall_command(cmd):
                layer.lifecycle_firewall.append(
                    {"hook": hook, "command": cmd, "locator": f"{path}:{hook}"}
                )

    # --- Features (ids only; SPEC §1 S5 A1 iv) ---
    feats = data.get("features")
    if isinstance(feats, dict):
        layer.features.extend(sorted(str(k) for k in feats))

    # --- vendor hint (x-isocheck or customizations.isocheck) ---
    hint = data.get("x-isocheck") or (data.get("customizations") or {}).get("isocheck")
    if isinstance(hint, dict):
        if isinstance(hint.get("vendor"), str):
            layer.vendor_hint = hint["vendor"]
        if isinstance(hint.get("service"), str) and not refs["service"]:
            refs["service"] = hint["service"]

    # --- claims from name / label fields (comments handled by loader) ---
    name = data.get("name")
    if isinstance(name, str):
        from .util import implies_isolation_claim

        if implies_isolation_claim(name):
            layer.claims.append(
                {"source": path, "text": f'name: "{name}"', "implies_isolation": True}
            )

    return layer, refs


_LIFECYCLE_HOOKS = (
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)


def _flatten_command(value) -> list[str]:
    """A lifecycle command is a string, an exec-form array, or an object of
    named parallel commands (each a string or array). Return one string per
    command; anything else yields nothing."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [" ".join(str(v) for v in value)] if value else []
    if isinstance(value, dict):
        out: list[str] = []
        for k in sorted(value):
            out.extend(_flatten_command(value[k]) if not isinstance(value[k], dict) else [])
        return out
    return []


def _parse_devcontainer_mount(m) -> Optional[dict]:
    if isinstance(m, str):
        if "=" in m:  # "source=...,target=...,type=bind"
            from .util import _parse_mount_kv

            return _parse_mount_kv(m)
        return parse_volume_short(m)
    if isinstance(m, dict):
        source = m.get("source")
        target = m.get("target")
        mtype = m.get("type", "bind")
        ro = str(m.get("readonly", "")).lower() == "true"
        from ..epm import is_credential_path

        return {
            "source": source,
            "target": target,
            "rw": not ro,
            "is_host_path": mtype == "bind" and bool(source),
            "is_credential_path": is_credential_path(source or ""),
            "named": source if mtype == "volume" else None,
        }
    return None


def _fold_run_args(layer: Layer, parsed: dict) -> None:
    """Merge parsed runArgs into the inline devcontainer layer."""
    if parsed["privileged"] is not None:
        layer.privileged = parsed["privileged"]
        layer.locators.update({"privileged": parsed["locators"].get("privileged", layer.locators.get("privileged"))})
    layer.cap_add.extend(parsed["cap_add"])
    layer.cap_drop.extend(parsed["cap_drop"])
    for fld in ("net_namespace", "pid_namespace", "ipc_namespace", "seccomp", "apparmor", "read_only_rootfs", "allow_priv_escalation", "egress"):
        if parsed[fld] is not None:
            setattr(layer, fld, parsed[fld])
    if parsed["user"] is not None:
        layer.user = parsed["user"]
    for m in parsed["mounts"]:
        layer.mounts.append(m)
        if is_docker_sock_mount(m):
            layer.docker_sock = True
    if parsed["docker_sock"]:
        layer.docker_sock = True
    # merge locators (namespaces.* etc.)
    for k, v in parsed["locators"].items():
        layer.locators.setdefault(k, v)
