"""Deterministic serialization helpers (DECISIONS D-12).

The whole point of this module: identical inputs must produce a byte-identical
report. Every place the core emits JSON goes through :func:`to_json` so the key
order, separators and trailing newline are fixed regardless of dict insertion
order or platform.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def to_json(obj: Any) -> str:
    """Serialize ``obj`` to a canonical, deterministic JSON string.

    ``sort_keys=True`` removes any dependence on dict construction order;
    ``ensure_ascii=False`` keeps vendor quotes readable and stable. A trailing
    newline is appended so file writes are byte-identical to CLI stdout.
    """
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))
