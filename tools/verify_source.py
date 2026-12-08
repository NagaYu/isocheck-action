"""Check 2 of BUSINESS-PHASE1-DESIGN.md §3.5, run in the development repository (development tool):

  python3 -I -B action/tools/verify_source.py [--vendor <dir>] [--dev-repo <CellWall>] [--public-clone <dir>]
  -> exit 0 (OK) or 1 (mismatch; every mismatch is printed)

What it checks (blob and tree SHA-1s are recomputed from the vendored bytes, not read from MANIFEST):
  1. MANIFEST agrees with the design's fixed values (pins.py): schema, baseline commit and tree, the two exceptions
     (ids, paths, before / after blobs), source tree, snapshots tree. A MANIFEST edited consistently with tampered
     files still fails here.
  2. vendor/isocheck/ is the exception commit's isocheck/ tree: the recomputed tree equals source.isocheck_tree, and
     the files' blobs equal git's entries for that tree (git ls-tree of source.commit:isocheck when committed; before
     the commit, the recomputed tree of the development working tree).
  3. Against the baseline tree fab9cce5 (read with git), exactly the two exception files differ, nothing is added or
     removed, and their before / after blobs are as recorded.
  4. vendor/snapshots/ recomputes to source.snapshots_tree (1597cabb), which is also the development repository's
     snapshots/ tree (at source.commit, or at HEAD before the commit).
  5. vendor/LICENSE is the recorded blob, and the public clone's LICENSE at the recorded tag is that blob.
  6. public_release (filled in since T-13; repo, tag and commit are compared in 1): its isocheck_tree equals
     source.isocheck_tree.
Check 1 (sha256 of every vendored file against MANIFEST "files") is wrapper/vendor_check.py; run both.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import gitobj  # noqa: E402
import pins  # noqa: E402


def _git(repo, *args):
    res = subprocess.run(["git", "-C", repo] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise RuntimeError("git %s: %s" % (" ".join(args), res.stderr.decode(errors="replace").strip()))
    return res.stdout.decode()


def _ls_tree(repo, treeish):
    out = {}
    for line in _git(repo, "ls-tree", "-r", "-z", treeish).split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            out[path] = meta.split()[2]
    return out


def _vendored_blobs(vendor_dir, top):
    root = os.path.join(vendor_dir, top)
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in filenames:
            full = os.path.join(dirpath, name)
            with open(full, "rb") as fh:
                out[os.path.relpath(full, root).replace(os.sep, "/")] = gitobj.blob_sha1(fh.read())
    return out


def _worktree_blobs(repo, top):
    out = {}
    for path in _git(repo, "ls-files", "-z", "--", top).split("\0"):
        if path:
            with open(os.path.join(repo, *path.split("/")), "rb") as fh:
                out[path[len(top) + 1:]] = gitobj.blob_sha1(fh.read())
    return out


def verify(vendor_dir, dev_repo, public_clone=None):
    """Return a list of mismatch messages (empty = OK)."""
    errors = []
    try:
        with open(os.path.join(vendor_dir, "MANIFEST.json"), encoding="utf-8") as fh:
            m = json.load(fh)
    except (OSError, ValueError) as exc:
        return ["MANIFEST unreadable: %s" % exc]

    # 1. MANIFEST against the design's fixed values
    src, base = m.get("source") or {}, m.get("baseline") or {}
    expect = [("schema", m.get("schema"), "isocheck.vendor-manifest/v1"),
              ("baseline.commit", base.get("commit"), pins.BASELINE_COMMIT),
              ("baseline.isocheck_tree", base.get("isocheck_tree"), pins.BASELINE_ISOCHECK_TREE),
              ("source.isocheck_tree", src.get("isocheck_tree"), pins.SOURCE_ISOCHECK_TREE),
              ("source.snapshots_tree", src.get("snapshots_tree"), pins.SNAPSHOTS_TREE),
              ("public_release", [(m.get("public_release") or {}).get(k) for k in ("repo", "tag", "commit")],
               [pins.PUBLIC_REPO, pins.PUBLIC_RELEASE_TAG, pins.PUBLIC_RELEASE_COMMIT]),
              ("exceptions", [(e.get("id"), e.get("path"), e.get("baseline_blob"), e.get("blob"))
                              for e in m.get("exceptions") or []],
               [(e["id"], e["path"], e["baseline_blob"], e["blob"]) for e in pins.EXCEPTIONS])]
    for name, got, want in expect:
        if got != want:
            errors.append("MANIFEST %s is %r, design says %r" % (name, got, want))
    exceptions = {e["path"]: e for e in pins.EXCEPTIONS}

    # 2. vendor/isocheck/ = the exception commit's isocheck/ tree
    iso = _vendored_blobs(vendor_dir, "isocheck")
    files = {f.get("path"): f for f in m.get("files") or []}
    for rel, sha in sorted(iso.items()):
        rec = files.get("isocheck/" + rel)
        if rec is None or rec.get("git_blob") != sha:
            errors.append("vendor/isocheck/%s: blob %s differs from MANIFEST" % (rel, sha))
    iso_tree = gitobj.tree_sha1(iso) if iso else None
    if iso_tree != pins.SOURCE_ISOCHECK_TREE:
        errors.append("vendor/isocheck/ recomputes to tree %s, not source.isocheck_tree %s"
                      % (iso_tree, pins.SOURCE_ISOCHECK_TREE))
    commit = src.get("commit")
    try:
        if commit:
            if _git(dev_repo, "rev-parse", commit + ":isocheck").strip() != pins.SOURCE_ISOCHECK_TREE:
                errors.append("source.commit %s: its isocheck/ is not the source tree" % commit)
            dev_iso = _ls_tree(dev_repo, commit + ":isocheck")
            dev_snap_tree = _git(dev_repo, "rev-parse", commit + ":snapshots").strip()
        else:
            dev_iso = _worktree_blobs(dev_repo, "isocheck")
            dev_snap_tree = _git(dev_repo, "rev-parse", "HEAD:snapshots").strip()
            if gitobj.tree_sha1(dev_iso) != pins.SOURCE_ISOCHECK_TREE:
                errors.append("development working tree's isocheck/ no longer recomputes to the source tree")
        for rel in sorted(set(iso) | set(dev_iso)):
            if iso.get(rel) != dev_iso.get(rel):
                errors.append("isocheck/%s: vendored blob %s, source blob %s" % (rel, iso.get(rel), dev_iso.get(rel)))

        # 3. against the baseline: exactly E-1 and E-2
        if _git(dev_repo, "rev-parse", pins.BASELINE_COMMIT + ":isocheck").strip() != pins.BASELINE_ISOCHECK_TREE:
            errors.append("baseline commit's isocheck/ is not %s" % pins.BASELINE_ISOCHECK_TREE)
        baseline = _ls_tree(dev_repo, pins.BASELINE_ISOCHECK_TREE)
        added, removed = sorted(set(iso) - set(baseline)), sorted(set(baseline) - set(iso))
        if added or removed:
            errors.append("against the baseline: added %s, removed %s" % (added, removed))
        changed = sorted("isocheck/" + p for p in iso if p in baseline and iso[p] != baseline[p])
        if changed != sorted(exceptions):
            errors.append("files differing from the baseline: %s (expected exactly %s)" % (changed, sorted(exceptions)))
        for path, e in sorted(exceptions.items()):
            rel = path[len("isocheck/"):]
            if baseline.get(rel) != e["baseline_blob"]:
                errors.append("%s: baseline blob is %s, recorded %s" % (e["id"], baseline.get(rel), e["baseline_blob"]))
            if iso.get(rel) != e["blob"]:
                errors.append("%s: vendored blob is %s, recorded %s" % (e["id"], iso.get(rel), e["blob"]))

        # 4. snapshots
        snap = _vendored_blobs(vendor_dir, "snapshots")
        snap_tree = gitobj.tree_sha1(snap) if snap else None
        if snap_tree != pins.SNAPSHOTS_TREE or dev_snap_tree != pins.SNAPSHOTS_TREE:
            errors.append("snapshots: vendored tree %s, source tree %s, expected %s"
                          % (snap_tree, dev_snap_tree, pins.SNAPSHOTS_TREE))
    except RuntimeError as exc:
        errors.append(str(exc))

    # 5. LICENSE
    lic = m.get("vendor_license") or {}
    try:
        with open(os.path.join(vendor_dir, "LICENSE"), "rb") as fh:
            lic_blob = gitobj.blob_sha1(fh.read())
    except OSError:
        lic_blob = None
    if not (lic_blob == lic.get("git_blob") == pins.PUBLIC_LICENSE_BLOB):
        errors.append("vendor/LICENSE blob %s, MANIFEST %s, expected %s"
                      % (lic_blob, lic.get("git_blob"), pins.PUBLIC_LICENSE_BLOB))
    if public_clone and os.path.isdir(public_clone):
        try:
            got = _git(public_clone, "rev-parse", pins.PUBLIC_LICENSE_TAG + ":LICENSE").strip()
            if got != pins.PUBLIC_LICENSE_BLOB:
                errors.append("public clone LICENSE at %s is %s" % (pins.PUBLIC_LICENSE_TAG, got))
        except RuntimeError as exc:
            errors.append(str(exc))

    # 6. public release (filled in since T-13)
    rel = m.get("public_release") or {}
    if rel.get("isocheck_tree") != pins.SOURCE_ISOCHECK_TREE:
        errors.append("public_release.isocheck_tree %r is not the source tree" % rel.get("isocheck_tree"))
    if public_clone and os.path.isdir(public_clone):
        try:
            got = _git(public_clone, "rev-parse", pins.PUBLIC_RELEASE_TAG + "^{commit}").strip()
            if got != pins.PUBLIC_RELEASE_COMMIT:
                errors.append("public clone tag %s is %s" % (pins.PUBLIC_RELEASE_TAG, got))
        except RuntimeError as exc:
            errors.append(str(exc))
    return errors


def main(argv):
    def opt(name, default):
        return argv[argv.index(name) + 1] if name in argv else default

    vendor = opt("--vendor", os.path.join(ACTION, "vendor"))
    dev_repo = opt("--dev-repo", os.path.dirname(ACTION))
    clone = opt("--public-clone", os.path.join(os.path.dirname(os.path.abspath(dev_repo)), "isocheck-public"))
    errors = verify(vendor, dev_repo, clone)
    with open(os.path.join(vendor, "MANIFEST.json"), encoding="utf-8") as fh:
        m = json.load(fh)
    for e in errors:
        print("MISMATCH: " + e)
    print("source identity: %s (source commit: %s)" % ("FAIL" if errors else "OK", m["source"].get("commit") or
                                                      "none yet, working tree"))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
