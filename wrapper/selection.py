"""Step ② select: which targets of one tree are scanned (BUSINESS-PHASE1-DESIGN.md §4.1, §4.2; R-10; T-2).

A target is a name and an ordered list of files (paths relative to the tree root, passed to the detector in that
order: the Compose -f order). This module reads file names only, never file contents; the one exception of §2.1 ②
(the Compose de-duplication reads the devcontainer targets' verdict JSON, `effective_posture.sources`) is
`compose_is_covered`, called by the entry point once the devcontainer targets have run.

§4.1 -- input `targets`, one target per line, `name: path [path ...]`:
  * blank lines are ignored; the name is the text before the first ':' (stripped), the paths are the rest split on
    whitespace (a path cannot contain whitespace; recorded as a limit in BUSINESS-PHASE2-2.md);
  * input errors (the whole input is rejected, nothing runs, exit 2): a line without ':', an empty name, a line with
    no path, a name used twice, an absolute path, a path that leaves the tree (`..` after normalisation);
  * paths are passed exactly as written (the verdict JSON records them as given, I-1); whether the file exists and
    can be parsed is the detector's to say (its exit 2, an input error of that target, §9.4).
  * the limit of 20 targets per tree (§4.2 item 5) applies to an explicit list too (owner's decision, T-3
    session): the entry point scans the first 20 in the order written and records the rest as not scanned.

§4.2 -- discovery, when `targets` is empty:
  1. devcontainer: `.devcontainer/devcontainer.json`, `.devcontainer.json`, `.devcontainer/<dir>/devcontainer.json`
     (one level; <dir> in code-point order). Each is one target named by its path.
  2. Compose: the first of compose.yaml, compose.yml, docker-compose.yaml, docker-compose.yml at the root, followed
     by the first of the overrides in the same order (compose.override.yaml, ...), as one target named by its first
     path. It is not scanned when every one of its files is among the `effective_posture.sources` of a devcontainer
     target's verdict (the devcontainer already composed it).
  3. A Dockerfile on its own is never discovered (O-6b open).
  4. No target: the summary says so, exit 0.
  5. At most 20 targets per tree, in the order above; the rest are recorded as not scanned.
  Names are matched exactly (case included), by listing directories, so that a case-insensitive file system gives
  the same targets and the same path strings as a case-sensitive one.
"""
import os
import posixpath

MAX_DISCOVERED = 20
DEVCONTAINER_FIXED = (".devcontainer/devcontainer.json", ".devcontainer.json")
DEVCONTAINER_DIR = ".devcontainer"
DEVCONTAINER_NAME = "devcontainer.json"
COMPOSE_FILES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
COMPOSE_OVERRIDES = tuple(n.rsplit(".", 1)[0] + ".override." + n.rsplit(".", 1)[1] for n in COMPOSE_FILES)


class TargetsError(ValueError):
    pass


def _bad_path(p):
    if p.startswith(("/", "\\")) or (len(p) > 1 and p[1] == ":") or p.startswith("~"):
        return "absolute path"
    norm = posixpath.normpath(p.replace("\\", "/"))
    if norm == ".." or norm.startswith("../"):
        return "path leaves the tree"
    if norm == ".":
        return "path is the tree root"
    return None


def parse_targets(text):
    """Returns [{"name", "files"}] in input order, or raises TargetsError with every problem found (one per line)."""
    targets, problems, seen = [], [], {}
    for n, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if ":" not in line:
            problems.append("targets line %d: no ':' (expected `name: path [path ...]`)" % n)
            continue
        name, rest = line.split(":", 1)
        name, files = name.strip(), rest.split()
        if not name:
            problems.append("targets line %d: empty name" % n)
            continue
        if not files:
            problems.append("targets line %d (%s): no path" % (n, name))
            continue
        if name in seen:
            problems.append("targets line %d: name %r is already used on line %d" % (n, name, seen[name]))
            continue
        seen[name] = n
        bad = [(f, _bad_path(f)) for f in files if _bad_path(f)]
        if bad:
            problems.extend("targets line %d (%s): %s: %s" % (n, name, why, f) for f, why in bad)
            continue
        targets.append({"name": name, "files": files})
    if problems:
        raise TargetsError(problems)
    return targets


def _entries(d):
    try:
        return set(os.listdir(d))
    except OSError:
        return set()


def exists_exact(root, rel):
    """True when `rel` (posix, relative) names a regular file under root with exactly these names (case included)."""
    cur = root
    parts = rel.split("/")
    for i, part in enumerate(parts):
        if part not in _entries(cur):
            return False
        cur = os.path.join(cur, part)
        if i < len(parts) - 1 and not os.path.isdir(cur):
            return False
    return os.path.isfile(cur)


def discover_devcontainers(root):
    found = [p for p in DEVCONTAINER_FIXED if exists_exact(root, p)]
    d = os.path.join(root, DEVCONTAINER_DIR)
    if DEVCONTAINER_DIR in _entries(root) and os.path.isdir(d):
        for sub in sorted(_entries(d)):
            rel = "%s/%s/%s" % (DEVCONTAINER_DIR, sub, DEVCONTAINER_NAME)
            if os.path.isdir(os.path.join(d, sub)) and exists_exact(root, rel):
                found.append(rel)
    return [{"name": p, "files": [p], "kind": "devcontainer"} for p in found]


def discover_compose(root):
    base = next((n for n in COMPOSE_FILES if exists_exact(root, n)), None)
    if base is None:
        return None
    files = [base]
    over = next((n for n in COMPOSE_OVERRIDES if exists_exact(root, n)), None)
    if over:
        files.append(over)
    return {"name": base, "files": files, "kind": "compose"}


def compose_is_covered(compose_files, devcontainer_verdicts):
    """§4.2 item 2: the name of the first devcontainer target whose verdict's effective_posture.sources contains every
    Compose file (paths compared after posix normalisation: the detector records a referenced file as
    `.devcontainer/../compose.yaml`), or None."""
    want = {posixpath.normpath(f) for f in compose_files}
    for name, doc in devcontainer_verdicts:
        srcs = ((doc or {}).get("effective_posture") or {}).get("sources") or []
        have = {posixpath.normpath(s.get("path", "").replace("\\", "/")) for s in srcs if isinstance(s, dict)}
        if want <= have:
            return name
    return None
