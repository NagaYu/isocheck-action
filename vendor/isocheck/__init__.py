"""IsoCheck — deterministic, offline verifier of agent-sandbox isolation posture.

The core is a pure function ``(inputs, snapshots) → report`` (``engine.analyze``).
All state (snapshots, bench, config) lives outside the core and is passed in.
"""

from .version import ISOCHECK_VERSION, SCHEMA_VERSION

__all__ = ["ISOCHECK_VERSION", "SCHEMA_VERSION"]
__version__ = ISOCHECK_VERSION
