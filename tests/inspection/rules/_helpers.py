"""Shared helpers for rule tests that scan a whole setup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

import harness_eval.inspection  # noqa: F401 — registers all rules
from harness_eval.cli import cli
from harness_eval.core.setup import discover_setup
from harness_eval.inspection.engine import inspect_setup


def diags(results: Any, rule_id: str) -> list:
    """Diagnostics of one rule from a lint result or a list of them."""
    if not isinstance(results, list):
        results = [results]
    return [d for r in results for d in r.diagnostics if d.rule_id == rule_id]


def scan(root: Path, rules: dict[str, str]) -> list:
    """Discover the setup at *root* and run *rules* over it."""
    return inspect_setup(discover_setup("t", str(root)), rules)


def listed_rule(rule_id: str) -> dict[str, Any]:
    """The entry `harness-eval rules --format json` prints for *rule_id*."""
    result = CliRunner().invoke(cli, ["rules", "--format", "json"])
    assert result.exit_code == 0
    return {entry["id"]: entry for entry in json.loads(result.output)}[rule_id]
