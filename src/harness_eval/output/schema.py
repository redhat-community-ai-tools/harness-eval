"""Version marker and published JSON Schemas for ``--format json`` output.

The compatibility policy is in ``docs/json-output.md``. In short: adding a
field bumps MINOR, and removing, renaming, retyping or redefining one bumps
MAJOR. The number is independent of the package version.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# One version for every JSON document: the outputs share finding and metadata
# objects, so a change to those would otherwise need several numbers bumped.
JSON_SCHEMA_VERSION = "1.0"

_SCHEMA_DIR = Path(__file__).resolve().parent.parent / "data" / "schemas"

# Schema name -> what the document is. `harness-gate` and `rules` print a bare
# JSON array, which has no place for a version field; their schemas describe
# the shape only.
SCHEMAS: dict[str, str] = {
    "harness-autonomy": "harness-autonomy --format json",
    "harness-gate": "harness-gate --format json (bare array, unversioned)",
    "harness-lint": "harness-lint --format json",
    "harness-review": "harness-review --format json",
    "harness-security": "harness-security --format json",
    "report-card": "the file written by harness-lint --report-card",
    "rules": "rules --format json (bare array, unversioned)",
}


def schema_path(name: str) -> Path:
    if name not in SCHEMAS:
        raise KeyError(name)
    return _SCHEMA_DIR / f"{name}.schema.json"


def load_schema(name: str) -> dict[str, Any]:
    """Load the published JSON Schema (draft 2020-12) called ``name``."""
    loaded: dict[str, Any] = json.loads(schema_path(name).read_text(encoding="utf-8"))
    return loaded
