"""Where a finding is shown (BUSINESS-PHASE1-DESIGN.md §5.2 注記, §8.1 位置). Used by the annotations now (T-2) and
meant for SARIF's locations later (T-3).

File and locator, from the finding's `provenance`, in the four shapes the detector writes:
  {"winning_source", "locator", ...}                      the field's winning source (most classes)
  {"evidence": [{"source", "locator", ...}, ...]}         S2, S4: the first cited item
  {"evidence": [{"locator": "<path>:<key>", "hook"}]}     S3 lifecycle-firewall INDETERMINATE: the path in the locator
  {"<field>": {"winning_source", "locator", ...}, ...}    S5: the first field (the detector's order) with a source
The file is normalised (the detector records a file reached through a devcontainer reference as
`.devcontainer/../compose.yaml`). A vendor snapshot (`vendor:<name>`), no source at all (for example `{}`), or a path
that is absolute or leaves the tree falls back to the target's first file, line 1 (`fallback-target-file`).

Line (§8.1, a deterministic estimate): the locator's last element is searched for in the file and the first line
containing it is used (`locator-key-search`). Dockerfile locators that end in a line number (`Dockerfile:12`) use that
number (`locator-line`). The file is read only when its sha256 is the one the verdict records for that path (so the
line is about the bytes the detector judged); otherwise, and when nothing is found, line 1 (`fallback-line-1`).
"""
import hashlib
import os
import posixpath
import re

_TRAILING_NOTE = re.compile(r"\s*\(.*\)\s*$")
_INDEX = re.compile(r"\[[^\]]*\]$")


def norm(path):
    """posix-normalised relative path, or None when absolute / outside the tree / a vendor snapshot."""
    if not isinstance(path, str) or not path or path.startswith("vendor:"):
        return None
    p = path.replace("\\", "/")
    if p.startswith("/") or (len(p) > 1 and p[1] == ":"):
        return None
    p = posixpath.normpath(p)
    if p == "." or p == ".." or p.startswith("../"):
        return None
    return p


def recorded_sha(verdict, rel):
    for group in ((verdict.get("effective_posture") or {}).get("sources") or [], verdict.get("inputs") or []):
        for s in group:
            if isinstance(s, dict) and norm(s.get("path")) == rel:
                return s.get("sha256")
    return None


def locator_key(locator, source):
    """('line', n) | ('key', text) | None."""
    if not isinstance(locator, str) or not locator:
        return None
    loc = _TRAILING_NOTE.sub("", locator)
    if isinstance(source, str) and loc.startswith(source + ":"):
        loc = loc[len(source) + 1:]
    elif ":" in loc and "/" in loc.split(":", 1)[0]:
        loc = loc.split(":", 1)[1]
    if loc.isdigit():
        return ("line", int(loc))
    last = _INDEX.sub("", loc.rsplit(".", 1)[-1]).strip()
    return ("key", last) if last else None


def _text(tree, rel, sha):
    if not sha:
        return None
    p = os.path.join(tree, *rel.split("/"))
    try:
        with open(p, "rb") as fh:
            b = fh.read()
    except OSError:
        return None
    if hashlib.sha256(b).hexdigest() != sha:
        return None
    return b.decode("utf-8", "replace")


def primary(prov):
    """(source path or None, locator or None) from one finding's provenance (the four shapes above)."""
    if not isinstance(prov, dict):
        return None, None
    if prov.get("winning_source"):
        return prov["winning_source"], prov.get("locator")
    ev = prov.get("evidence")
    if isinstance(ev, list):
        for e in ev:
            if not isinstance(e, dict):
                continue
            loc = e.get("locator") if isinstance(e.get("locator"), str) else None
            if e.get("source"):
                return e["source"], loc
            if loc and ":" in loc:
                return _TRAILING_NOTE.sub("", loc).rsplit(":", 1)[0], loc
        return None, None
    for v in prov.values():
        if isinstance(v, dict) and v.get("winning_source"):
            return v["winning_source"], v.get("locator")
    return None, None


def locate(tree, verdict, finding, target_files):
    """(tree-relative file or None, line, method)."""
    src, locator = primary(finding.get("provenance"))
    rel = norm(src)
    if rel is None:
        rel = norm(target_files[0]) if target_files else None
        if rel is None:
            return None, None, "no-file"
        return rel, 1, "fallback-target-file"
    text = _text(tree, rel, recorded_sha(verdict, rel))
    key = locator_key(locator, src)
    if text is not None and key is not None:
        lines = text.split("\n")
        if key[0] == "line":
            if 1 <= key[1] <= len(lines):
                return rel, key[1], "locator-line"
        else:
            for n, line in enumerate(lines, 1):
                if key[1] in line:
                    return rel, n, "locator-key-search"
    return rel, 1, "fallback-line-1"
