"""SARIF v2.1.0 output for CI integration (GitHub code scanning, etc.)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from harness_eval.inspection.types import Finding, InspectionResult, Severity, finding_data_field
from harness_eval.output.metadata import EvalMetadata

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_SEVERITY_MAP = {
    Severity.ERROR: "error",
    Severity.WARNING: "warning",
    Severity.INFO: "note",
}


def _build_rule_descriptors(findings: list[Finding]) -> list[dict[str, Any]]:
    from harness_eval.inspection.registry import get_rule

    seen: dict[str, dict[str, Any]] = {}
    for f in findings:
        if f.rule_id in seen:
            continue
        props: dict[str, Any] = {"tags": [f.category.value]}
        rule = get_rule(f.rule_id)
        if rule and rule.meta.frameworks:
            props["frameworks"] = rule.meta.frameworks
        descriptor: dict[str, Any] = {
            "id": f.rule_id,
            "shortDescription": {"text": f.rule_id},
            "properties": props,
        }
        seen[f.rule_id] = descriptor
    return list(seen.values())


def _relativize_to_root(file_path: str, scan_root: str) -> str:
    try:
        return Path(os.path.relpath(file_path, scan_root)).as_posix()
    except ValueError:
        return file_path


def _build_result(finding: Finding, rule_index: dict[str, int], scan_root: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index.get(finding.rule_id, 0),
        "level": _SEVERITY_MAP.get(finding.severity, "note"),
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _relativize_to_root(finding.location.file, scan_root),
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {"startLine": finding.location.start_line or 1},
                },
            }
        ],
    }
    if finding.fix:
        result["fixes"] = [
            {
                "description": {"text": finding.fix.description},
            }
        ]
    if finding.reachability:
        result.setdefault("properties", {})["reachability"] = finding.reachability
    if finding.reachability_evidence:
        result.setdefault("properties", {})["reachabilityEvidence"] = finding.reachability_evidence
    if finding.trigger_breadth:
        result.setdefault("properties", {})["triggerBreadth"] = finding.trigger_breadth
    evidence = finding_data_field(finding)
    if evidence:
        result.setdefault("properties", {}).update(evidence)
    if finding.suppressed:
        # Listed with --show-suppressed: an evaluator-ignore comment in the
        # scanned file hid it. SARIF consumers treat it as suppressed in source.
        result["suppressions"] = [{"kind": "inSource"}]
    return result


def format_sarif(
    inspection_results: list[InspectionResult],
    metadata: EvalMetadata | None = None,
    scan_root: str | None = None,
    show_suppressed: bool = False,
) -> dict[str, Any]:
    root = str(Path(scan_root).resolve()) if scan_root else os.getcwd()
    all_findings = [d for r in inspection_results for d in r.diagnostics]

    rules = _build_rule_descriptors(all_findings)
    rule_index = {r["id"]: i for i, r in enumerate(rules)}

    version = metadata.version if metadata else "dev"

    root_uri = Path(root).as_uri()
    if not root_uri.endswith("/"):
        root_uri += "/"

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "harness-eval",
                "version": version,
                "informationUri": "https://github.com/redhat-community-ai-tools/harness-eval",
                "rules": rules,
            },
        },
        "results": [_build_result(f, rule_index, root) for f in all_findings],
        "originalUriBaseIds": {
            "%SRCROOT%": {"uri": root_uri},
        },
    }

    evidence = metadata.evidence if metadata else None
    if evidence is not None:
        if evidence.vcs_revision:
            # SARIF 2.1.0 requires repositoryUri on every versionControlDetails;
            # GitHub code scanning rejects the file without it. Fall back to the
            # scan root as a file URI when the checkout has no remote.
            repository_uri = evidence.vcs_remote or Path(evidence.scan_root).resolve().as_uri()
            run["versionControlProvenance"] = [
                {"repositoryUri": repository_uri, "revisionId": evidence.vcs_revision}
            ]
        run["properties"] = {
            "setupFingerprint": evidence.setup_fingerprint,
            "rulesDigest": evidence.rules_digest,
            "rulesCount": evidence.rules_count,
            "targetRulesLoaded": evidence.target_rules_loaded,
            "configDigest": evidence.config_digest,
            "preset": evidence.preset,
            "baselineDigest": evidence.baseline_digest,
            "baselineSuppressed": evidence.baseline_suppressed,
            "inventoryFiles": evidence.inventory_files,
            "excludes": list(evidence.excludes),
        }

    inline_suppressed = sum(r.suppression_count for r in inspection_results)
    if evidence is not None or inline_suppressed or show_suppressed:
        props = run.setdefault("properties", {})
        props["inlineSuppressed"] = inline_suppressed
        props["inlineSuppressedShown"] = show_suppressed

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }
