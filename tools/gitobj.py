"""Git object hashing without git (development tooling). Lets the identity checks recompute blob and tree SHA-1s
from the vendored bytes, independently of any repository, and compare them with git's own answers."""
import hashlib


def blob_sha1(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tree_sha1(blobs):
    """Tree SHA-1 of {relative path ("a/b.py"): blob sha1}. Every file is mode 100644 (checked by the callers)."""
    root = {}
    for path, sha in blobs.items():
        node = root
        parts = path.split("/")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                raise ValueError("path is both a file and a directory: %s" % path)
        if parts[-1] in node:
            raise ValueError("duplicate path: %s" % path)
        node[parts[-1]] = sha
    return _tree(root)


def _tree(node):
    entries = []
    for name, value in node.items():
        if isinstance(value, dict):
            entries.append((name + "/", b"40000 " + name.encode() + b"\0" + bytes.fromhex(_tree(value))))
        else:
            entries.append((name, b"100644 " + name.encode() + b"\0" + bytes.fromhex(value)))
    body = b"".join(e for _, e in sorted(entries, key=lambda x: x[0].encode()))
    return hashlib.sha1(b"tree %d\0" % len(body) + body).hexdigest()
