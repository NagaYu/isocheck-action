"""Build action/vendor/ and write vendor/MANIFEST.json (BUSINESS-PHASE1-DESIGN.md §2.4, §3.5; R-5, R-8). Development
tool: runs only in the CellWall development folder, never in the Action.

  python3 -I -B action/tools/build_vendor.py --commit <exception commit> --pyyaml-site <site-packages>
  python3 -I -B action/tools/build_vendor.py --worktree               --pyyaml-site <site-packages>

Options: --dev-repo <CellWall> (default: the folder above action/), --public-clone <isocheck-public> (default:
../isocheck-public next to it), --fp-manifest <FlagBound/action/vendor/MANIFEST.sha256> (default: next to it; the
PyYAML cross-check is skipped with a notice if the file is absent), --out <dir> (default: action/vendor).

Source of isocheck/ and snapshots/:
  --commit  reads them from the git object database at the exception commit (not the working tree).
  --worktree  (only until the owner commits T-0) reads the tracked files of the working tree, after checking that
            nothing under isocheck/ or snapshots/ is untracked, deleted or executable. MANIFEST then records
            "commit": null; rerun with --commit once the exception commit exists.
Either way the build aborts, leaving --out untouched, unless:
  - isocheck/ hashes to the tree pinned in pins.py (eb67cda3, T-0 V-7) and has 18 files;
  - against the baseline tree fab9cce5 exactly the two exception files differ (E-1 epm.py, E-2 version.py), with the
    pinned before / after blobs, and no file is added or removed;
  - snapshots/ hashes to 1597cabb (4 files);
  - LICENSE in the public clone at tag v1.0.1 is the pinned blob;
  - the public clone's tag v1.1.0 (public_release) is the pinned commit and its isocheck/ is the tree above;
  - every PyYAML 6.0.3 file matches the installed wheel's RECORD (sha256) and, if available, the FlagParity build's
    vendor/MANIFEST.sha256 ("the same PyYAML as FlagParity").
Copies are byte for byte. MANIFEST.json is written with sorted keys and no timestamps, so a rebuild from the same
source is byte-identical. It never changes the development repository, the public clone or the PyYAML install.
"""
import base64
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import gitobj  # noqa: E402
import pins  # noqa: E402

SCHEMA = "isocheck.vendor-manifest/v1"


class BuildError(Exception):
    pass


def git(repo, *args):
    res = subprocess.run(["git", "-C", repo] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        raise BuildError("git %s failed: %s" % (" ".join(args), res.stderr.decode(errors="replace").strip()))
    return res.stdout


def git_text(repo, *args):
    return git(repo, *args).decode().strip()


def ls_tree(repo, treeish):
    """{path: blob} of a tree, recursively; every entry must be a 100644 blob."""
    out = {}
    for line in git(repo, "ls-tree", "-r", "-z", treeish).decode().split("\0"):
        if not line:
            continue
        meta, path = line.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind != "blob" or mode != "100644":
            raise BuildError("unexpected entry in %s: %r" % (treeish, line))
        out[path] = sha
    return out


def read_commit(repo, commit):
    full = git_text(repo, "rev-parse", "--verify", commit + "^{commit}")
    payload = {}
    for top in ("isocheck", "snapshots"):
        for path, sha in ls_tree(repo, "%s:%s" % (full, top)).items():
            data = git(repo, "cat-file", "blob", sha)
            if gitobj.blob_sha1(data) != sha:
                raise BuildError("blob %s does not hash to itself" % sha)
            payload["%s/%s" % (top, path)] = data
    return full, payload


def read_worktree(repo):
    for flag, what in (("-o", "untracked"), ("-d", "deleted")):
        extra = git(repo, "ls-files", flag, "--exclude-standard", "--", "isocheck", "snapshots").decode().split()
        if extra:
            raise BuildError("%s files under isocheck/ or snapshots/: %s" % (what, ", ".join(extra)))
    payload = {}
    for path in git(repo, "ls-files", "-z", "--", "isocheck", "snapshots").decode().split("\0"):
        if not path:
            continue
        full = os.path.join(repo, *path.split("/"))
        if os.path.islink(full) or not os.path.isfile(full):
            raise BuildError("not a regular file: %s" % path)
        if os.stat(full).st_mode & 0o111:
            raise BuildError("executable bit set (would not be mode 100644): %s" % path)
        with open(full, "rb") as fh:
            payload[path] = fh.read()
    return None, payload


def check_detector(repo, payload):
    iso = {p[len("isocheck/"):]: gitobj.blob_sha1(d) for p, d in payload.items() if p.startswith("isocheck/")}
    snap = {p[len("snapshots/"):]: gitobj.blob_sha1(d) for p, d in payload.items() if p.startswith("snapshots/")}
    if len(iso) != pins.ISOCHECK_FILES or len(snap) != pins.SNAPSHOT_FILES:
        raise BuildError("expected %d + %d files, found %d + %d"
                         % (pins.ISOCHECK_FILES, pins.SNAPSHOT_FILES, len(iso), len(snap)))
    iso_tree = gitobj.tree_sha1(iso)
    if iso_tree != pins.SOURCE_ISOCHECK_TREE:
        raise BuildError("isocheck/ is tree %s, expected %s" % (iso_tree, pins.SOURCE_ISOCHECK_TREE))
    snap_tree = gitobj.tree_sha1(snap)
    if snap_tree != pins.SNAPSHOTS_TREE:
        raise BuildError("snapshots/ is tree %s, expected %s" % (snap_tree, pins.SNAPSHOTS_TREE))
    if git_text(repo, "rev-parse", pins.BASELINE_COMMIT + ":isocheck") != pins.BASELINE_ISOCHECK_TREE:
        raise BuildError("baseline commit's isocheck/ is not %s" % pins.BASELINE_ISOCHECK_TREE)
    base = ls_tree(repo, pins.BASELINE_ISOCHECK_TREE)
    if set(base) != set(iso):
        raise BuildError("file set differs from the baseline: added %s, removed %s"
                         % (sorted(set(iso) - set(base)), sorted(set(base) - set(iso))))
    changed = sorted("isocheck/" + p for p in iso if iso[p] != base[p])
    want = sorted(e["path"] for e in pins.EXCEPTIONS)
    if changed != want:
        raise BuildError("files differing from the baseline are %s, expected exactly %s" % (changed, want))
    for e in pins.EXCEPTIONS:
        rel = e["path"][len("isocheck/"):]
        if base[rel] != e["baseline_blob"] or iso[rel] != e["blob"]:
            raise BuildError("%s %s: blobs %s -> %s, expected %s -> %s"
                             % (e["id"], e["path"], base[rel], iso[rel], e["baseline_blob"], e["blob"]))
    return iso_tree, snap_tree


def read_license(clone):
    commit = git_text(clone, "rev-parse", "--verify", pins.PUBLIC_LICENSE_TAG + "^{commit}")
    if commit != pins.PUBLIC_LICENSE_COMMIT:
        raise BuildError("tag %s in %s is %s, expected %s"
                         % (pins.PUBLIC_LICENSE_TAG, clone, commit, pins.PUBLIC_LICENSE_COMMIT))
    sha = git_text(clone, "rev-parse", commit + ":LICENSE")
    if sha != pins.PUBLIC_LICENSE_BLOB:
        raise BuildError("public LICENSE is blob %s, expected %s" % (sha, pins.PUBLIC_LICENSE_BLOB))
    data = git(clone, "cat-file", "blob", sha)
    if gitobj.blob_sha1(data) != sha:
        raise BuildError("LICENSE blob does not hash to itself")
    return data


def read_public_release(clone):
    commit = git_text(clone, "rev-parse", "--verify", pins.PUBLIC_RELEASE_TAG + "^{commit}")
    if commit != pins.PUBLIC_RELEASE_COMMIT:
        raise BuildError("tag %s in %s is %s, expected %s"
                         % (pins.PUBLIC_RELEASE_TAG, clone, commit, pins.PUBLIC_RELEASE_COMMIT))
    tree = git_text(clone, "rev-parse", commit + ":isocheck")
    if tree != pins.SOURCE_ISOCHECK_TREE:
        raise BuildError("isocheck/ at %s is tree %s, expected the source tree %s"
                         % (pins.PUBLIC_RELEASE_TAG, tree, pins.SOURCE_ISOCHECK_TREE))
    return commit, tree


def read_pyyaml(site, fp_manifest):
    info = os.path.join(site, "pyyaml-%s.dist-info" % pins.PYYAML_VERSION)
    record = {}
    with open(os.path.join(info, "RECORD"), newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if len(row) >= 2 and row[1].startswith("sha256="):
                record[row[0]] = row[1][len("sha256="):]
    wanted = [(rel, rel) for rel in sorted(record) if rel.startswith("yaml/") and rel.endswith(".py")]
    wanted.append(("pyyaml-%s.dist-info/licenses/LICENSE" % pins.PYYAML_VERSION, "yaml/LICENSE"))
    payload = {}
    for rel, dest in wanted:
        with open(os.path.join(site, *rel.split("/")), "rb") as fh:
            data = fh.read()
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        if digest != record.get(rel):
            raise BuildError("PyYAML file differs from its wheel RECORD: %s" % rel)
        payload[dest] = data
    if len(payload) != pins.PYYAML_FILES:
        raise BuildError("expected %d PyYAML files, found %d" % (pins.PYYAML_FILES, len(payload)))
    if any(not (d.endswith(".py") or d == "yaml/LICENSE") for d in payload):
        raise BuildError("unexpected PyYAML file (C extension?)")
    fp_checked = False
    if fp_manifest and os.path.isfile(fp_manifest):
        fp = {}
        with open(fp_manifest, encoding="utf-8") as fh:
            for line in fh:
                h, p = line.rstrip("\n").split("  ", 1)
                if p.startswith("yaml/"):
                    fp[p] = h
        ours = {p: hashlib.sha256(d).hexdigest() for p, d in payload.items()}
        if fp != ours:
            raise BuildError("PyYAML files differ from the FlagParity build (%s)" % fp_manifest)
        fp_checked = True
    return payload, fp_checked


def build_manifest(commit, iso_tree, snap_tree, files, fp_checked, release):
    return {
        "schema": SCHEMA,
        "source": {
            "repo": pins.DEV_REPO_LABEL,
            "commit": commit,
            "commit_state": "committed" if commit else
            "uncommitted: built from the working tree before the T-0 exception commit; rebuild with --commit",
            "isocheck_tree": iso_tree,
            "snapshots_tree": snap_tree,
        },
        "baseline": {
            "commit": pins.BASELINE_COMMIT,
            "isocheck_tree": pins.BASELINE_ISOCHECK_TREE,
            "note": pins.BASELINE_NOTE,
        },
        "exceptions": [dict(e) for e in pins.EXCEPTIONS],
        "public_release": {
            "repo": pins.PUBLIC_REPO,
            "tag": pins.PUBLIC_RELEASE_TAG,
            "commit": release[0],
            "isocheck_tree": release[1],
            "state": "released 2026-12-07 (T-13); isocheck_tree equals source.isocheck_tree",
        },
        "vendor_license": {
            "repo": pins.PUBLIC_REPO,
            "tag": pins.PUBLIC_LICENSE_TAG,
            "commit": pins.PUBLIC_LICENSE_COMMIT,
            "path": "LICENSE",
            "git_blob": pins.PUBLIC_LICENSE_BLOB,
            "note": "record copy of the public repository's LICENSE; the free Action's terms are EULA.md (T-9)",
        },
        "third_party": [{
            "name": "PyYAML",
            "version": pins.PYYAML_VERSION,
            "licence": "MIT",
            "dir": "yaml/",
            "files": pins.PYYAML_FILES,
            "source": "pyyaml-%s wheel, pure-Python modules and licence file checked against its RECORD; "
                      "no C extension (_yaml) so yaml.__with_libyaml__ is False" % pins.PYYAML_VERSION,
            "same_as_flagparity_build": fp_checked,
        }],
        "files": files,
    }


def main(argv):
    def opt(name, default=None):
        return argv[argv.index(name) + 1] if name in argv else default

    dev_repo = os.path.abspath(opt("--dev-repo", os.path.dirname(ACTION)))
    tools_root = os.path.dirname(dev_repo)
    clone = os.path.abspath(opt("--public-clone", os.path.join(tools_root, "isocheck-public")))
    fp_manifest = opt("--fp-manifest", os.path.join(tools_root, "FlagBound", "action", "vendor", "MANIFEST.sha256"))
    out = os.path.abspath(opt("--out", os.path.join(ACTION, "vendor")))
    site = opt("--pyyaml-site")
    if site is None or (("--commit" in argv) == ("--worktree" in argv)):
        sys.stderr.write(__doc__)
        return 2
    try:
        if "--commit" in argv:
            commit, payload = read_commit(dev_repo, opt("--commit"))
        else:
            commit, payload = read_worktree(dev_repo)
        iso_tree, snap_tree = check_detector(dev_repo, payload)
        payload["LICENSE"] = read_license(clone)
        release = read_public_release(clone)
        yml, fp_checked = read_pyyaml(site, fp_manifest)
        payload.update(yml)
    except (BuildError, OSError) as exc:
        sys.stderr.write("build_vendor: refused: %s\n" % exc)
        return 1

    files = []
    for path in sorted(payload):
        data = payload[path]
        if path.startswith(("isocheck/", "snapshots/")):
            source = "%s:%s" % (commit or "worktree", path)
        elif path == "LICENSE":
            source = "%s@%s:LICENSE" % (pins.PUBLIC_REPO, pins.PUBLIC_LICENSE_TAG)
        else:
            source = "PyYAML %s wheel" % pins.PYYAML_VERSION
        files.append({"path": path, "source": source, "git_blob": gitobj.blob_sha1(data),
                      "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    manifest = build_manifest(commit, iso_tree, snap_tree, files, fp_checked, release)

    # write to a fresh directory next to --out, then swap, so a failure never leaves a half-built vendor/
    parent = os.path.dirname(out)
    os.makedirs(parent, exist_ok=True)
    stage = tempfile.mkdtemp(prefix=".vendor-build-", dir=parent)
    try:
        for path, data in payload.items():
            dest = os.path.join(stage, *path.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
        with open(os.path.join(stage, "MANIFEST.json"), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        if os.path.isdir(out):
            shutil.rmtree(out)
        os.rename(stage, out)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    print("vendor/: %d files (isocheck %d, snapshots %d, yaml %d, LICENSE 1); source %s; isocheck tree %s"
          % (len(files), pins.ISOCHECK_FILES, pins.SNAPSHOT_FILES, len(yml), commit or "worktree (uncommitted)",
             iso_tree[:12]))
    if not fp_checked:
        print("notice: FlagParity MANIFEST.sha256 not found; PyYAML checked against the wheel RECORD only")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
