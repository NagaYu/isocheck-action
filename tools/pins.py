"""Values fixed by the design and by T-0 (BUSINESS-PHASE1-DESIGN.md §3.1, §3.5; BUSINESS-PHASE2-0.md §1, §2, §3 V-7).

Development tooling only (never run by the Action). build_vendor.py refuses to build, and verify_source.py fails,
when the source or MANIFEST.json disagrees with these. Changing one of them is a design change (a new exception,
E-3 or later, decided by the owner), not a tooling change.
"""

DEV_REPO_LABEL = "CellWall (development, local)"

# Baseline: the detector GATE 2 holdout v5 measured (FAIL), HEAD of fix-fuzz-round1 before T-0.
BASELINE_COMMIT = "4fd4820410e0f75e43cf0241bb970737670caf58"
BASELINE_ISOCHECK_TREE = "fab9cce5e1ab3a18e9ba2dbdd25a1df8643284ee"
BASELINE_NOTE = "detector measured by GATE 2 holdout v5 (FAIL)"

# The exception commit's trees. isocheck/ = baseline + E-1 + E-2 (T-0 report V-7); snapshots/ unchanged.
SOURCE_ISOCHECK_TREE = "eb67cda394376aff91f0c572eff76ea6d290837f"
SNAPSHOTS_TREE = "1597cabb0ef77416a3dfe8458ecca2ef67961c2d"
ISOCHECK_FILES = 18
SNAPSHOT_FILES = 4

EXCEPTIONS = (
    {"id": "E-1", "path": "isocheck/epm.py",
     "baseline_blob": "d4a40c6260b7635798432a51e37967f7b9fcb162",
     "blob": "47f089990f0f7387abc82f2b610e7d9298763935",
     "reason": "GATE2-V5-REPORT §6.1; DECISIONS D-24"},
    {"id": "E-2", "path": "isocheck/version.py",
     "baseline_blob": "f8d3a643fdad5b1a0006c4344bad9cb3d9d75b68",
     "blob": "50178cd7ec0955b98b967dad04969a979234e1ef",
     "reason": "BUSINESS-GATE0 O-4; DECISIONS D-25"},
)

# vendor/LICENSE: the public repository's LICENSE (record copy), read from the local clone's object database.
PUBLIC_REPO = "NagaYu/isocheck"
PUBLIC_LICENSE_COMMIT = "1d574d2de292101a874708d436ea8157ada0f34c"   # tag v1.0.1 in ../isocheck-public
PUBLIC_LICENSE_TAG = "v1.0.1"
PUBLIC_LICENSE_BLOB = "5852b3523f2a47b6c00a380b026348b2dda51a33"

# The public release the Action is tied to (§3.6, R-6), released 2026-12-07 (T-13). Its isocheck/ tree must be
# SOURCE_ISOCHECK_TREE; build_vendor.py reads both from the public clone's tag and refuses otherwise.
PUBLIC_RELEASE_TAG = "v1.1.0"
PUBLIC_RELEASE_COMMIT = "d9c675e4c941f9c442725b19e4e24ac604c3af51"

PYYAML_VERSION = "6.0.3"
PYYAML_FILES = 18   # 17 pure-Python modules + LICENSE (no C extension, no _yaml shim)
