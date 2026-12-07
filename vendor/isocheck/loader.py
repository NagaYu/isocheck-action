"""Edge I/O: read files, detect formats, resolve references, order layers.

Everything in this module touches the filesystem; the pure core (``engine.py``)
never does. The loader turns a list of CLI paths into the ordered ``Layer`` list
the core consumes, resolving devcontainer → Compose/Dockerfile references and
cross-file Compose ``extends`` to *lower*-precedence layers, and binding a
vendor snapshot as the base layer when an ``x-isocheck.vendor`` hint is present.
"""

from __future__ import annotations

import os
from datetime import date

import yaml

from .epm import Layer
from .parsers.compose import parse_compose
from .parsers.devcontainer import parse_devcontainer
from .parsers.dockerfile import parse_dockerfile
from .parsers.util import scan_claims
from .snapshots import is_stale, snapshot_to_layer


class LoadError(ValueError):
    """Raised for unreadable / unparseable input → CLI exit 2."""


def detect_format(path: str) -> str | None:
    base = os.path.basename(path).lower()
    if base == "dockerfile" or base.endswith(".dockerfile") or base.startswith("dockerfile."):
        return "dockerfile"
    if "devcontainer" in base and base.endswith(".json"):
        return "devcontainer"
    if base.endswith((".yml", ".yaml")) and ("compose" in base or "docker-compose" in base):
        return "compose"
    if base.endswith((".yml", ".yaml")):
        return "compose"  # default a bare yaml to compose
    if base.endswith(".json"):
        return "devcontainer"
    return None


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        raise LoadError(f"cannot read {path}: {exc}") from exc


def _parse_one(path: str, fmt: str) -> tuple[Layer, dict, str]:
    text = _read(path)
    # Parser-native exceptions (yaml.YAMLError from PyYAML; ValueError, which
    # also covers json.JSONDecodeError and the compose "top level is not a
    # mapping" raise) are wrapped into LoadError here at the loader boundary, so
    # malformed input becomes the clean `isocheck: …` error with exit 2 (SPEC §4)
    # instead of escaping as a traceback. Well-formed inputs are unaffected.
    try:
        if fmt == "compose":
            layer, refs = parse_compose(text, path)
        elif fmt == "dockerfile":
            layer, refs = parse_dockerfile(text, path), {}
        elif fmt == "devcontainer":
            layer, refs = parse_devcontainer(text, path)
        else:
            raise LoadError(f"unknown format for {path}")
    except LoadError:
        raise
    except (yaml.YAMLError, ValueError) as exc:
        raise LoadError(f"cannot parse {path} ({fmt}): {exc}") from exc
    # recover isolation claims that live in comments (stripped by the parsers)
    for c in scan_claims(text, path):
        layer.claims.append(c)
    return layer, refs, text


def _expand(path: str, fmt: str, unresolved: list[dict]) -> list[Layer]:
    """Expand one input path into an ordered (low→high precedence) layer list,
    resolving any references it declares."""
    layer, refs, _text = _parse_one(path, fmt)
    base_dir = os.path.dirname(path)
    lower: list[Layer] = []

    if fmt == "devcontainer":
        # referenced Dockerfile (lowest), then Compose files, then this inline
        if refs.get("dockerfile"):
            rp = os.path.join(base_dir, refs["dockerfile"])
            if os.path.isfile(rp):
                lower.append(_parse_one(rp, "dockerfile")[0])
            else:
                unresolved.append({"ref": refs["dockerfile"], "from": path, "kind": "dockerfile"})
        for cf in refs.get("compose", []):
            rp = os.path.join(base_dir, cf)
            if os.path.isfile(rp):
                lower.extend(_expand(rp, "compose", unresolved))
            else:
                unresolved.append({"ref": cf, "from": path, "kind": "compose"})
        return lower + [layer]

    if fmt == "compose":
        for ext in refs.get("extends", []):
            rp = os.path.join(base_dir, ext["file"])
            if os.path.isfile(rp):
                lower.extend(_expand(rp, "compose", unresolved))
            else:
                unresolved.append({"ref": ext["file"], "from": path, "kind": "extends"})
        return lower + [layer]

    return [layer]


def build_layers(
    paths: list[str], snapshots: dict, analyzed: date
) -> tuple[list[Layer], list[dict], set, list[dict]]:
    """Return (ordered_layers, snapshots_used, stale_vendor_paths, unresolved)."""
    unresolved: list[dict] = []
    layers: list[Layer] = []

    for p in paths:
        fmt = detect_format(p)
        if fmt is None:
            raise LoadError(f"cannot detect a supported format for '{p}' "
                            "(expected Compose, Dockerfile or devcontainer.json)")
        if not os.path.isfile(p):
            raise LoadError(f"no such file: {p}")
        layers.extend(_expand(p, fmt, unresolved))

    # vendor binding: first hint wins; bound as the lowest-precedence base layer
    snapshots_used: list[dict] = []
    stale_vendor_paths: set = set()
    hint = next((ly.vendor_hint for ly in layers if ly.vendor_hint), None)
    bound_by = "x-isocheck" if hint else None
    if not hint:
        # SPEC §3 A1 (D-15): an unambiguous in-config marker names the vendor.
        marker = infer_vendor_marker(layers)
        if marker:
            hint, bound_by = marker
    if hint:
        snap = snapshots.get(hint)
        if snap is None:
            unresolved.append({"ref": f"vendor:{hint}", "from": "x-isocheck.vendor", "kind": "snapshot"})
        else:
            vlayer = snapshot_to_layer(snap)
            layers = [vlayer] + layers
            stale = is_stale(snap, analyzed)
            if stale:
                stale_vendor_paths.add(vlayer.path)
            snapshots_used.append(
                {
                    "vendor": snap["vendor"],
                    "snapshot_id": snap["snapshot_id"],
                    "retrieved_at": snap["retrieved_at"],
                    "max_age_days": snap["max_age_days"],
                    "stale": stale,
                    "bound_by": bound_by,
                }
            )

    return layers, snapshots_used, stale_vendor_paths, unresolved


# SPEC §3 Amendment A1 marker table (D-15): final Dockerfile stage image prefix
# -> vendor snapshot name. E2B images are deliberately absent (egress is set per
# sandbox in SDK calls, D-06).
_VENDOR_MARKERS = (
    ("docker/sandbox-templates", "docker-sandboxes"),
    ("docker.io/docker/sandbox-templates", "docker-sandboxes"),
)


def infer_vendor_marker(layers: list[Layer]) -> tuple[str, str] | None:
    """Return (vendor, bound_by) when the runtime Dockerfile's final stage is a
    known vendor template image; ``None`` otherwise. Reads only ``FROM``."""
    dockerfiles = [ly for ly in layers if ly.format == "dockerfile"]
    if not dockerfiles or not dockerfiles[-1].base_image:
        return None
    image = dockerfiles[-1].base_image.lower()
    repo = image.split("@", 1)[0]
    repo = repo.rsplit(":", 1)[0] if ":" in repo.rsplit("/", 1)[-1] else repo
    for prefix, vendor in _VENDOR_MARKERS:
        if repo == prefix:
            return vendor, f"marker:FROM {dockerfiles[-1].base_image}"
    return None
