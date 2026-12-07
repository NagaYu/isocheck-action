"""Docker Compose parser → ``Layer`` (SPEC §2, §3).

Carries S2, S3, S4, S5 (and S1 via ``network_mode: host``). Richest surface and
home of the composition headline. Multiple ``-f`` files and cross-file
``extends`` are handled as separate layers by ``loader.py``; same-file
``extends`` is folded here with Compose merge semantics (sequences append,
scalars replace — SPEC §3, cited in ``docs/merge-citations.md``).

Target service selection (deterministic): an ``x-isocheck.service`` hint wins;
else the first of ``agent``/``sandbox``/``app``/``devcontainer`` that exists;
else the sole service; else the alphabetically-first service, with a note.
"""

from __future__ import annotations

from typing import Optional

import yaml

from ..determinism import sha256_text
from ..epm import Layer, looks_secretish
from .util import (
    implies_isolation_claim,
    is_credential_path,
    is_docker_sock_mount,
    parse_volume_short,
    user_from_spec,
)

_PREFERRED_SERVICES = ("agent", "sandbox", "app", "devcontainer")
_SECRETISH_FILENAME = ("secret", "credential", "cred", "token", "password", "passwd")


def _merge_service(base: dict, over: dict) -> dict:
    """Merge two service mappings with Compose semantics (for same-file
    ``extends``). Lists append; scalars/maps are replaced by ``over``."""
    out = dict(base)
    for k, v in over.items():
        if k == "networks" and k in out and isinstance(out[k], (list, dict)) and isinstance(v, (list, dict)):
            # The attached-network list merges by name in either form (extends:
            # "Keys in mappings of the main service definition override keys";
            # sequences are combined), so the referenced service's networks
            # stay attached. (GATE2-FIX3-REPORT §3)
            merged = {n: None for n in out[k]} if isinstance(out[k], list) else dict(out[k])
            if isinstance(v, dict):
                merged.update(v)
            else:
                for n in v:
                    merged.setdefault(n, None)
            out[k] = merged
        elif k in out and isinstance(out[k], list) and isinstance(v, list):
            out[k] = out[k] + v
        else:
            out[k] = v
    return out


def _choose_service(services: dict, hint: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """Return (service_name, note)."""
    if not services:
        return None, None
    if hint and hint in services:
        return hint, None
    for pref in _PREFERRED_SERVICES:
        if pref in services:
            return pref, None
    if len(services) == 1:
        return next(iter(services)), None
    name = sorted(services)[0]
    return name, (
        f"multiple services present {sorted(services)}; analyzed "
        f"'{name}' (no x-isocheck.service hint)"
    )


def parse_compose(text: str, path: str) -> tuple[Layer, dict]:
    doc = yaml.safe_load(text) or {}
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: top-level Compose document is not a mapping")

    layer = Layer(path=path, format="compose", sha256=sha256_text(text))
    refs: dict = {"extends": []}

    services = doc.get("services") or {}
    networks_top = doc.get("networks") or {}

    hint_block = doc.get("x-isocheck") or {}
    vendor_hint = hint_block.get("vendor") if isinstance(hint_block, dict) else None
    service_hint = hint_block.get("service") if isinstance(hint_block, dict) else None
    if isinstance(vendor_hint, str):
        layer.vendor_hint = vendor_hint

    # Top-level network definitions that state `internal` explicitly. They are
    # resolved across -f files by the composition engine (mappings merge; a
    # higher file's `internal` replaces a lower one). (GATE2-FIX2-REPORT §3)
    if isinstance(networks_top, dict):
        for nname, ndef in networks_top.items():
            if isinstance(ndef, dict) and "internal" in ndef:
                layer.compose_network_internal[str(nname)] = bool(ndef["internal"])

    svc_name, note = _choose_service(services, service_hint)
    if svc_name is None:
        # nothing to analyze; still a valid (empty-posture) layer
        return layer, refs
    svc = dict(services[svc_name] or {})
    loc = f"services.{svc_name}"

    # --- same-file / cross-file extends ---
    ext = svc.get("extends")
    if isinstance(ext, dict):
        ext_file = ext.get("file")
        ext_service = ext.get("service")
        if ext_file:
            refs["extends"].append({"file": ext_file, "service": ext_service})
        elif ext_service and ext_service in services:
            base_svc = dict(services[ext_service] or {})
            svc = _merge_service(base_svc, svc)
            loc = f"services.{svc_name} (extends {ext_service})"
            # The referenced service is the lower-precedence definition
            # (extends: "Keys in the main service definition take precedence").
            # Folding both into one layer would lose a read-only it declared
            # and the extending service replaced, so record that claim for the
            # S5 fact. (GATE2-FIX3-REPORT §5)
            if base_svc.get("read_only") is True and svc.get("read_only") is False:
                layer.read_only_rootfs_claims.append(f"services.{ext_service}.read_only")

    if note:
        layer.claims.append({"source": path, "text": note, "implies_isolation": False})

    _parse_service(layer, svc, path, loc, networks_top)
    return layer, refs


def _parse_service(layer: Layer, svc: dict, path: str, loc: str, networks_top: dict) -> None:
    # privileged
    if isinstance(svc.get("privileged"), bool):
        layer.privileged = svc["privileged"]
        layer.locators["privileged"] = f"{loc}.privileged"

    # capabilities
    for c in svc.get("cap_add") or []:
        layer.cap_add.append(str(c))
    if svc.get("cap_add"):
        layer.locators["capabilities.add"] = f"{loc}.cap_add"
    for c in svc.get("cap_drop") or []:
        layer.cap_drop.append(str(c))
    if svc.get("cap_drop"):
        layer.locators["capabilities.drop"] = f"{loc}.cap_drop"

    # user
    if svc.get("user") is not None:
        layer.user = user_from_spec(str(svc["user"]))
        layer.locators["user"] = f"{loc}.user"

    # namespaces + egress from network_mode / networks.
    # A layer speaks to egress ONLY when it declares networking; a layer that
    # says nothing about the network leaves egress None so it never clobbers a
    # lower layer's blocked posture across an override chain. When no layer
    # declares networking, the EPM egress stays "unset", which S3 treats as the
    # Compose default (open bridge, no egress firewall).
    nm = svc.get("network_mode")
    svc_nets = svc.get("networks")
    egress: Optional[dict] = None
    if isinstance(nm, str):
        layer.compose_network_mode = True
        if nm == "host":
            layer.net_namespace = "host"
            layer.locators["namespaces.network"] = f"{loc}.network_mode"
            egress = {"mode": "open", "allow": [], "dns_controlled": False}
        elif nm == "none":
            # Record the explicit non-host namespace so a higher-precedence
            # file can REPLACE a lower `network_mode: host` (SPEC §3: scalar
            # `network_mode` is replaced). (GATE2-FIX-REPORT §1)
            layer.net_namespace = "private"
            layer.locators["namespaces.network"] = f"{loc}.network_mode"
            egress = {"mode": "blocked", "allow": [], "dns_controlled": False}
        elif nm.startswith(("service:", "container:")):
            egress = None  # inherits another container's stack
        else:
            # bridge / default / a named external network → open egress,
            # private network namespace (see the `none` branch).
            layer.net_namespace = "private"
            layer.locators["namespaces.network"] = f"{loc}.network_mode"
            egress = {"mode": "open", "allow": [], "dns_controlled": False}
        if egress is not None:
            layer.locators["egress"] = f"{loc}.network_mode"
    elif svc_nets is not None:
        names = list(svc_nets.keys()) if isinstance(svc_nets, dict) else list(svc_nets)
        if names:
            layer.compose_service_networks = [str(n) for n in names]
            # Same-file reading; the composition engine re-decides it against
            # the merged network definitions of every -f file.
            all_internal = all(
                bool((networks_top.get(n) or {}).get("internal")) for n in names
            )
            egress = {"mode": "blocked" if all_internal else "open", "allow": [], "dns_controlled": False}
            layer.locators["egress"] = f"{loc}.networks" + (" (internal)" if all_internal else "")
    if egress is not None:
        layer.egress = egress

    if svc.get("pid") == "host":
        layer.pid_namespace = "host"
        layer.locators["namespaces.pid"] = f"{loc}.pid"
    if svc.get("ipc") == "host":
        layer.ipc_namespace = "host"
        layer.locators["namespaces.ipc"] = f"{loc}.ipc"
    elif svc.get("ipc") in ("private", "shareable", "none"):
        # Same defect as network_mode: an explicit non-host `ipc` must be able
        # to replace a lower `ipc: host`. (Compose `pid` has no explicit
        # private value — only host / service: / container: — so it needs no
        # counterpart.) (GATE2-FIX-REPORT §1)
        layer.ipc_namespace = "private"
        layer.locators["namespaces.ipc"] = f"{loc}.ipc"

    # security_opt
    for opt in svc.get("security_opt") or []:
        from .util import _apply_security_opt

        tmp: dict = {"locators": {}}
        _apply_security_opt(str(opt), tmp, f"{loc}.security_opt")
        for k in ("seccomp", "apparmor"):
            if tmp.get(k) is not None:
                setattr(layer, k, tmp[k])
                layer.locators[k] = f"{loc}.security_opt"
        if tmp.get("allow_priv_escalation") is not None:
            layer.allow_priv_escalation = tmp["allow_priv_escalation"]

    # read_only root fs
    if isinstance(svc.get("read_only"), bool):
        layer.read_only_rootfs = svc["read_only"]
        layer.locators["read_only_rootfs"] = f"{loc}.read_only"

    # volumes
    for idx, v in enumerate(svc.get("volumes") or []):
        mount = _parse_compose_volume(v)
        if mount:
            mount["_locator"] = f"{loc}.volumes[{idx}]"
            layer.mounts.append(mount)
            if mount.get("named"):
                layer.volumes.append(
                    {"name": mount["named"], "rw": mount["rw"], "shared_scope": "project"}
                )
            if is_docker_sock_mount(mount):
                layer.docker_sock = True
                layer.locators["docker_sock"] = f"{loc}.volumes[{idx}]"

    # environment
    _parse_environment(layer, svc.get("environment"), f"{loc}.environment")

    # env_file
    env_files = svc.get("env_file")
    if isinstance(env_files, str):
        env_files = [env_files]
    for ef in env_files or []:
        name = str(ef)
        secretish = any(s in name.lower() for s in _SECRETISH_FILENAME)
        layer.env.append(
            {
                "key": f"<env_file:{name}>",
                "from": "file",
                "looks_secretish": secretish,
                "_locator": f"{loc}.env_file",
            }
        )

    # labels → claims
    labels = svc.get("labels")
    label_items: list[str] = []
    if isinstance(labels, dict):
        label_items = [f"{k}={v}" for k, v in labels.items()]
    elif isinstance(labels, list):
        label_items = [str(x) for x in labels]
    for lab in label_items:
        if implies_isolation_claim(lab):
            layer.claims.append(
                {"source": path, "text": f"label: {lab}", "implies_isolation": True}
            )


def _parse_compose_volume(v) -> Optional[dict]:
    if isinstance(v, str):
        return parse_volume_short(v)
    if isinstance(v, dict):
        vtype = v.get("type", "volume")
        source = v.get("source")
        target = v.get("target")
        ro = bool(v.get("read_only"))
        is_host = vtype == "bind"
        return {
            "source": source,
            "target": target,
            "rw": not ro,
            "is_host_path": is_host,
            "is_credential_path": is_credential_path(source or ""),
            "named": source if vtype == "volume" else None,
        }
    return None


def _parse_environment(layer: Layer, env, locator: str) -> None:
    if env is None:
        return
    items: list[tuple[str, Optional[str]]] = []
    if isinstance(env, dict):
        items = [(str(k), None if v is None else str(v)) for k, v in env.items()]
    elif isinstance(env, list):
        for e in env:
            s = str(e)
            if "=" in s:
                k, val = s.split("=", 1)
                items.append((k, val))
            else:
                items.append((s, None))
    for key, val in items:
        if val is None:
            # "KEY" with no value → inherited from host environment
            src = "host"
        elif "${" in val:
            src = "host"
        else:
            src = "literal"
        layer.env.append(
            {
                "key": key,
                "from": src,
                "looks_secretish": looks_secretish(key),
                "_locator": locator,
            }
        )
