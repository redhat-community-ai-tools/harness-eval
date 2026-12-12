"""Baseline support for incremental adoption.

Create a snapshot of current findings so teams can adopt harness-eval
without fixing every pre-existing issue first. New findings are surfaced
while baselined ones are suppressed.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from typing import Any

from harness_eval.inspection.types import Finding, InspectionResult


def finding_key(finding: Finding, scan_root: Path | str) -> tuple[str, str, str]:
    """Identity of a finding that survives moving the tree: the rule, the
    file relative to the scan root, and a hash of the message with every
    occurrence of the root path blanked. Two checkouts of the same revision
    yield the same keys, which is what comparing a head against its base needs.
    """
    root = Path(scan_root).resolve()
    file = finding.location.file
    try:
        rel = str(Path(file).resolve().relative_to(root))
    except (ValueError, OSError):
        rel = file
    message = finding.message.replace(str(root), "<root>").replace(str(scan_root), "<root>")
    return (finding.rule_id, rel, hashlib.sha256(message.encode()).hexdigest()[:16])


def filter_pre_existing(
    results: list[InspectionResult],
    base_results: list[InspectionResult],
    scan_root: Path | str,
    base_root: Path | str,
) -> tuple[list[InspectionResult], int]:
    """Drop findings whose ``finding_key`` also occurs in *base_results*.

    *scan_root* and *base_root* are the roots each side was scanned from, so
    a base checkout in a temporary directory matches the working tree. Returns
    the filtered results and how many findings were dropped.
    """
    base_keys = {finding_key(d, base_root) for r in base_results for d in r.diagnostics}
    filtered: list[InspectionResult] = []
    dropped = 0
    for r in results:
        kept = [d for d in r.diagnostics if finding_key(d, scan_root) not in base_keys]
        dropped += len(r.diagnostics) - len(kept)
        filtered.append(
            replace(
                r,
                diagnostics=kept,
                error_count=sum(1 for d in kept if d.severity.value == "error"),
                warning_count=sum(1 for d in kept if d.severity.value == "warning"),
                info_count=sum(1 for d in kept if d.severity.value == "info"),
                fixable_count=sum(1 for d in kept if d.fix is not None),
            )
        )
    return filtered, dropped


def create_baseline(results: list[InspectionResult]) -> dict[str, Any]:
    """Build a baseline dict from current inspection results."""
    findings = []
    for r in results:
        for d in r.diagnostics:
            findings.append(
                {
                    "rule_id": d.rule_id,
                    "file": d.location.file,
                    "message_hash": hashlib.sha256(d.message.encode()).hexdigest()[:16],
                }
            )
    return {"version": "1.0", "findings": findings}


def filter_baselined(
    results: list[InspectionResult],
    baseline: dict[str, Any],
) -> list[InspectionResult]:
    """Remove findings that match the baseline, returning only new ones."""
    baseline_set = {
        (f["rule_id"], f["file"], f["message_hash"]) for f in baseline.get("findings", [])
    }
    filtered = []
    for r in results:
        new_diags = [
            d
            for d in r.diagnostics
            if (
                d.rule_id,
                d.location.file,
                hashlib.sha256(d.message.encode()).hexdigest()[:16],
            )
            not in baseline_set
        ]
        filtered.append(
            InspectionResult(
                target_path=r.target_path,
                target_name=r.target_name,
                tokens=r.tokens,
                target_type=r.target_type,
                diagnostics=new_diags,
                rules_run=r.rules_run,
                error_count=sum(1 for d in new_diags if d.severity.value == "error"),
                warning_count=sum(1 for d in new_diags if d.severity.value == "warning"),
                info_count=sum(1 for d in new_diags if d.severity.value == "info"),
                suppression_count=r.suppression_count,
                suppressed_diagnostics=r.suppressed_diagnostics,
            )
        )
    return filtered
