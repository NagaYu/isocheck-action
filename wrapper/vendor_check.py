"""Check 1 of BUSINESS-PHASE1-DESIGN.md §3.5: every vendored file matches vendor/MANIFEST.json.

Runs in the Action before the detector and in the Action's CI (stdlib only, no git):

  python3 -E -s -B -X utf8 -m wrapper.vendor_check <vendor dir>     -> exit 0 (match) or 2 (mismatch; §9.4)

The check is strict. It fails when
  - a file listed in MANIFEST "files" is missing, or its size or sha256 differs (one changed byte is enough),
  - its git blob SHA-1 (computed from the bytes) differs from the recorded one,
  - the vendor directory holds any file or directory that MANIFEST does not list, MANIFEST.json itself aside.
    This includes __pycache__/ and *.pyc: Python reads a matching .pyc even under -B, so a planted one would run
    in place of the checked source. The Action always runs Python with -B, so it never writes one itself.
  - MANIFEST is unreadable, has another schema, or lists a path twice or a path outside the vendor directory.
"""
import hashlib
import json
import os
import sys

SCHEMA = "isocheck.vendor-manifest/v1"
MANIFEST_NAME = "MANIFEST.json"


def blob_sha1(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def check(vendor_dir):
    """Return a list of mismatch messages (empty = the vendored files are exactly the MANIFEST)."""
    errors = []
    mpath = os.path.join(vendor_dir, MANIFEST_NAME)
    try:
        with open(mpath, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as exc:
        return ["MANIFEST unreadable: %s" % exc]
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        return ["MANIFEST schema is not %s" % SCHEMA]
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        return ["MANIFEST lists no files"]

    listed = set()
    for entry in files:
        rel = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel \
                or any(part in ("", ".", "..") for part in rel.split("/")) or rel == MANIFEST_NAME:
            errors.append("MANIFEST has a bad path: %r" % (rel,))
            continue
        if rel in listed:
            errors.append("MANIFEST lists %s twice" % rel)
            continue
        listed.add(rel)
        full = os.path.join(vendor_dir, *rel.split("/"))
        if os.path.islink(full) or not os.path.isfile(full):
            errors.append("missing (or not a regular file): %s" % rel)
            continue
        data = _read(full)
        if len(data) != entry.get("bytes"):
            errors.append("size differs: %s (%d, MANIFEST %r)" % (rel, len(data), entry.get("bytes")))
        if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
            errors.append("sha256 differs: %s" % rel)
        if blob_sha1(data) != entry.get("git_blob"):
            errors.append("git blob differs: %s" % rel)

    for dirpath, dirnames, filenames in os.walk(vendor_dir):
        dirnames.sort()
        for name in list(dirnames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                errors.append("unexpected link: %s" % os.path.relpath(full, vendor_dir).replace(os.sep, "/"))
                dirnames.remove(name)
        for name in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), vendor_dir).replace(os.sep, "/")
            if rel != MANIFEST_NAME and rel not in listed:
                errors.append("not in MANIFEST: %s" % rel)
    return errors


def main(argv):
    if len(argv) != 1:
        sys.stderr.write("usage: python3 -E -s -B -X utf8 -m wrapper.vendor_check <vendor dir>\n")
        return 2
    errors = check(argv[0])
    if errors:
        for e in errors:
            sys.stdout.write("::error title=IsoCheck vendor check::%s\n" % e)
        sys.stdout.write("vendor check: FAIL (%d mismatches); the detector is not run\n" % len(errors))
        return 2
    sys.stdout.write("vendor check: OK\n")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(newline="\n")   # LF on every runner (T-12 fix), as wrapper/__main__.py
    sys.exit(main(sys.argv[1:]))
