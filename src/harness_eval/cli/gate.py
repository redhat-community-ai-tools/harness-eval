"""harness-gate command: fast, LLM-free gate on corpus-validated rules."""

from __future__ import annotations

import json as json_mod
from pathlib import Path
from typing import Any

import click

from harness_eval.cli import cli
from harness_eval.cli._helpers import (
    apply_since,
    emit_output,
    exclude_option,
    scan_limit_options,
    scan_limits_from,
    since_option,
)
from harness_eval.inspection.types import InspectionResult, Severity, finding_data_field


@cli.command("harness-gate")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["json", "sarif"]),
    default=None,
    help="Output format. Default: one line per finding (rule id, file, message).",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True),
    default=None,
    help="Baseline JSON file. Suppress baselined findings.",
)
@since_option
@click.option(
    "--include-provisional",
    is_flag=True,
    help="Also run tier=provisional rules (0 corpus false positives, but fewer than 50 findings).",
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(),
    default=None,
    help="Write output to a file instead of stdout.",
)
@click.option(
    "--recursive",
    is_flag=True,
    help="Recursively search subdirectories for agent configs.",
)
@exclude_option
@scan_limit_options
def harness_gate(
    path: str,
    fmt: str | None,
    baseline_path: str | None,
    since_ref: str | None,
    include_provisional: bool,
    output_path: str | None,
    recursive: bool,
    exclude: tuple[str, ...],
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int,
    max_depth: int,
) -> None:
    """Gate on validated rules only. Runs tier=gating rules (add --include-provisional
    for the provisional tier), exits 1 on any error or warning, and never loads
    LLM extras. Info findings are printed and do not fail the command."""
    from harness_eval.config.presets import gate_rules
    from harness_eval.core.setup import discover_setup
    from harness_eval.inspection.engine import inspect_setup

    config_rules = gate_rules(include_provisional=include_provisional)
    target = Path(path)
    limits = scan_limits_from(max_file_bytes, max_total_bytes, max_files, max_depth)

    setup = None
    scan_catalog = None
    if target.is_dir():
        from harness_eval.inspection.engine import build_scan_catalog

        setup = discover_setup(
            name=target.name,
            path=path,
            recursive=recursive,
            exclude=exclude,
            limits=limits,
        )
        scan_catalog = build_scan_catalog(path)
        results = inspect_setup(setup, config_rules, catalog=scan_catalog)
    else:
        from harness_eval.cli.lint import _inspect_single_file

        results = _inspect_single_file(target, config_rules)

    baseline_suppressed = 0
    if baseline_path:
        from harness_eval.baseline import filter_baselined

        bl_data = json_mod.loads(Path(baseline_path).read_text(encoding="utf-8"))
        before = sum(len(r.diagnostics) for r in results)
        results = filter_baselined(results, bl_data)
        baseline_suppressed = before - sum(len(r.diagnostics) for r in results)

    since: dict[str, Any] | None = None
    if since_ref:

        def _scan_at_ref(base: Path) -> list[InspectionResult]:
            if not base.is_dir():
                from harness_eval.cli.lint import _inspect_single_file

                return _inspect_single_file(base, dict(config_rules))
            base_setup = discover_setup(
                name=target.name,
                path=str(base),
                recursive=recursive,
                exclude=exclude,
                limits=limits,
            )
            return inspect_setup(base_setup, dict(config_rules), catalog=scan_catalog)

        results, since = apply_since(
            results,
            target,
            since_ref,
            _scan_at_ref,
            exclude=exclude,
            max_file_bytes=max_file_bytes,
        )
        # stderr: the default and JSON outputs are line/list formats a caller parses.
        from harness_eval.since import since_terminal_line

        click.echo(since_terminal_line(since), err=True)

    findings = [d for r in results for d in r.diagnostics]

    if fmt == "sarif":
        from harness_eval.output.metadata import EvalMetadata
        from harness_eval.output.provenance import collect_scan_evidence
        from harness_eval.output.sarif import format_sarif

        evidence = None
        if setup is not None and scan_catalog is not None:
            evidence = collect_scan_evidence(
                setup,
                scan_catalog,
                config_rules,
                preset="gate+provisional" if include_provisional else "gate",
                excludes=exclude,
                baseline_path=baseline_path,
                baseline_suppressed=baseline_suppressed,
            )
        metadata = EvalMetadata(
            version=EvalMetadata.get_version(),
            duration_seconds=0.0,
            components_scanned=len(results),
            rules_checked=sum(len(r.rules_run) for r in results),
            invocation_source="cli",
            evidence=evidence,
        )
        sarif_doc = format_sarif(results, metadata, scan_root=path)
        if since is not None:
            sarif_doc["runs"][0].setdefault("properties", {})["harnessEval.since"] = since
        emit_output(json_mod.dumps(sarif_doc, indent=2), output_path)
    elif fmt == "json":
        out = [
            {
                "rule": d.rule_id,
                "file": d.location.file,
                "severity": d.severity.value,
                "message": d.message,
                **finding_data_field(d),
            }
            for d in findings
        ]
        emit_output(json_mod.dumps(out, indent=2), output_path)
    else:
        lines = [f"{d.rule_id}\t{d.location.file}\t{d.message}" for d in findings]
        emit_output("\n".join(lines) if lines else "No gating findings.", output_path)

    if any(d.severity != Severity.INFO for d in findings):
        raise SystemExit(1)
