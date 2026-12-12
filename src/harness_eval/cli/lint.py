"""harness-eval-lint command."""

from __future__ import annotations

import json as json_mod
import time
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
    show_suppressed_option,
    since_option,
    suppression_notice,
)
from harness_eval.cli._target import (
    ScanTargetType,
    open_target,
    reject_for_fetched_target,
    relabel_evidence,
    relabel_results,
    relabel_sarif,
    subdir_option,
)
from harness_eval.core.setup import discover_setup
from harness_eval.inspection.types import InspectionResult, finding_data_field
from harness_eval.output.metadata import EvalMetadata
from harness_eval.output.schema import JSON_SCHEMA_VERSION


def _inject_fix_counts(
    target: dict[str, Any],
    fixable_count: int,
    total_fixed: int,
    files_fixed: int,
    *,
    applied: bool,
    sarif: bool = False,
) -> None:
    """Inject fix-computation counts into a structured output dict.

    For SARIF, writes camelCase keys into *target* (the run-level
    ``properties`` dict).  For JSON, writes snake_case keys into the
    top-level output dict.
    """
    if sarif:
        target["fixableCount"] = fixable_count
        if applied:
            target["fixedCount"] = total_fixed
            target["filesFixed"] = files_fixed
    else:
        target["fixable_count"] = fixable_count
        if applied:
            target["fixed_count"] = total_fixed
            target["files_fixed"] = files_fixed


@cli.command("harness-lint")
@click.argument("path", type=ScanTargetType())
@click.option(
    "--preset",
    type=click.Choice(["recommended", "strict"]),
    default="recommended",
    help="Severity preset.",
)
@click.option(
    "--all",
    "everything",
    is_flag=True,
    help=(
        "Run every rule (block, policy, signal and advice), not only advice. "
        "The preset decides severities."
    ),
)
@click.option(
    "--format", "fmt", type=click.Choice(["terminal", "json", "sarif"]), default="terminal"
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(),
    default=None,
    help="Write output to file instead of stdout.",
)
@click.option("--fix", is_flag=True, help="Apply auto-fixes.")
@click.option(
    "--fail-on-error",
    is_flag=True,
    help="Exit with code 1 if any errors found. Useful for CI and hooks.",
)
@click.option(
    "--watch",
    is_flag=True,
    help="Watch files for changes and re-run lint automatically.",
)
@click.option(
    "--fail-on-warning",
    is_flag=True,
    help="Exit with code 1 if any warnings or errors found.",
)
@click.option(
    "--user-config",
    type=click.Path(),
    default=None,
    help="Path to ~/.claude directory for user-level CLAUDE.md discovery.",
)
@click.option(
    "--recursive",
    is_flag=True,
    help="Recursively search for agent configs in all subdirectories.",
)
@click.option(
    "--enforce",
    type=click.Choice(["strict", "advisory", "off"]),
    default=None,
    help="Enforcement mode: strict (exit 1 on any finding), advisory (exit 0 always), off (skip).",
)
@click.option(
    "--report-card",
    "report_card_path",
    type=click.Path(),
    default=None,
    help="Write a unified report card JSON to this path.",
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True),
    default=None,
    help="Path to baseline JSON file. Suppress baselined findings.",
)
@click.option(
    "--skill-token-budget",
    type=click.IntRange(min=1),
    default=None,
    metavar="TOKENS",
    help=(
        "Token limit for a skill body, checked by content/token-budget. "
        "Default: 5000, the Agent Skills guideline."
    ),
)
@subdir_option
@show_suppressed_option
@since_option
@exclude_option
@click.option(
    "--rules-from-target",
    is_flag=True,
    help=(
        "Load YAML rules from <path>/.harness-eval/rules. Off by default: "
        "regexes from the scanned tree run in-process and must be opted into."
    ),
)
@scan_limit_options
def eval_setup_lint(
    path: str,
    preset: str,
    everything: bool,
    fmt: str,
    output_path: str | None,
    fix: bool,
    fail_on_error: bool,
    watch: bool,
    fail_on_warning: bool,
    user_config: str | None,
    recursive: bool,
    enforce: str | None,
    report_card_path: str | None,
    baseline_path: str | None,
    skill_token_budget: int | None,
    subdir: str | None,
    show_suppressed: bool,
    since_ref: str | None,
    exclude: tuple[str, ...],
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int,
    max_depth: int,
    rules_from_target: bool,
) -> None:
    """Quality lint: advice rules plus system analysis (context budget,
    triggers, dependencies). No LLM; no network unless PATH is a URL. Exits 0
    unless a --fail-on or --enforce flag says otherwise; add --all to run
    every rule. Findings that evaluator-ignore comments in the scanned files
    suppressed are counted; --show-suppressed lists them and counts them
    toward the exit code.

    \b
    PATH is a local directory or file, a .zip file, or an https:// URL: a Git
    repository (shallow clone of the default branch) or a .zip download.
    Add --subdir to scan one directory inside a URL or zip target."""
    if enforce and (fail_on_error or fail_on_warning):
        raise click.UsageError(
            "--enforce is mutually exclusive with --fail-on-error and --fail-on-warning"
        )
    # A fetched copy is deleted after the scan, has no git history, and its
    # YAML rules are downloaded content: none of these flags make sense for it.
    reject_for_fetched_target(
        path, fix=fix, watch=watch, rules_from_target=rules_from_target, since=since_ref
    )

    if watch and since_ref:
        raise click.UsageError("--since cannot be combined with --watch")

    if watch:
        from harness_eval.watch import run_watch

        if fix:
            click.echo("Warning: --fix is ignored in watch mode.", err=True)
        if fail_on_error:
            click.echo("Warning: --fail-on-error is ignored in watch mode.", err=True)
        if fail_on_warning:
            click.echo("Warning: --fail-on-warning is ignored in watch mode.", err=True)
        if show_suppressed:
            click.echo("Warning: --show-suppressed is ignored in watch mode.", err=True)
        if skill_token_budget is not None:
            click.echo("Warning: --skill-token-budget is ignored in watch mode.", err=True)
        run_watch(
            path=path,
            preset=preset,
            everything=everything,
            fmt=fmt,
            user_config=user_config,
            recursive=recursive,
            load_target_yaml=rules_from_target,
            limits=scan_limits_from(max_file_bytes, max_total_bytes, max_files, max_depth),
            exclude=exclude,
        )
        return

    t0 = time.monotonic()
    from harness_eval.analysis.system import analyze_system
    from harness_eval.config.presets import lint_rules, with_skill_token_budget
    from harness_eval.inspection.engine import inspect_setup
    from harness_eval.inspection.fixer import apply_fixes
    from harness_eval.inspection.suppression import include_suppressed, inline_suppressed_count
    from harness_eval.output.report import format_json, format_terminal

    config_rules = with_skill_token_budget(
        lint_rules(preset, everything=everything), skill_token_budget
    )
    limits = scan_limits_from(max_file_bytes, max_total_bytes, max_files, max_depth)
    scan = open_target(path, subdir, limits)
    target = scan.path

    system = None
    since: dict[str, Any] | None = None

    if target.is_dir():
        setup = discover_setup(
            name=scan.setup_name,
            path=str(target),
            user_config_dir=user_config,
            recursive=recursive,
            exclude=exclude,
            limits=limits,
        )
        from harness_eval.inspection.engine import build_scan_catalog
        from harness_eval.output.provenance import collect_scan_evidence

        scan_catalog = build_scan_catalog(str(target), load_target_yaml=rules_from_target)
        results = inspect_setup(setup, config_rules, catalog=scan_catalog)
        if show_suppressed:
            results = include_suppressed(results)
        results = relabel_results(results, scan)

        baseline_suppressed = 0
        if baseline_path:
            import json as _json_bl

            from harness_eval.baseline import filter_baselined

            bl_data = _json_bl.loads(Path(baseline_path).read_text(encoding="utf-8"))
            before = sum(len(r.diagnostics) for r in results)
            results = filter_baselined(results, bl_data)
            baseline_suppressed = before - sum(len(r.diagnostics) for r in results)

        if since_ref:

            def _scan_at_ref(base: Path) -> list[InspectionResult]:
                base_setup = discover_setup(
                    name=target.name,
                    path=str(base),
                    user_config_dir=user_config,
                    recursive=recursive,
                    exclude=exclude,
                    limits=limits,
                )
                base_results = inspect_setup(base_setup, dict(config_rules), catalog=scan_catalog)
                # Judge both sides alike under --show-suppressed.
                return include_suppressed(base_results) if show_suppressed else base_results

            results, since = apply_since(
                results,
                target,
                since_ref,
                _scan_at_ref,
                exclude=exclude,
                max_file_bytes=max_file_bytes,
            )

        system = analyze_system(setup)

        metadata = EvalMetadata(
            version=EvalMetadata.get_version(),
            duration_seconds=time.monotonic() - t0,
            components_scanned=len(results),
            rules_checked=sum(len(r.rules_run) for r in results),
            invocation_source="cli",
            evidence=relabel_evidence(
                collect_scan_evidence(
                    setup,
                    scan_catalog,
                    config_rules,
                    preset=f"{preset}+all" if everything else f"{preset}+advice",
                    target_rules_loaded=rules_from_target,
                    excludes=exclude,
                    baseline_path=baseline_path,
                    baseline_suppressed=baseline_suppressed,
                    inline_suppressed=inline_suppressed_count(results),
                    inline_suppressed_shown=show_suppressed,
                ),
                scan,
            ),
        )
    else:
        results = _inspect_single_file(target, config_rules)
        if show_suppressed:
            results = include_suppressed(results)
        if since_ref:
            results, since = apply_since(
                results,
                target,
                since_ref,
                lambda base: (
                    include_suppressed(_inspect_single_file(base, config_rules))
                    if show_suppressed
                    else _inspect_single_file(base, config_rules)
                ),
                exclude=exclude,
                max_file_bytes=max_file_bytes,
            )

        metadata = EvalMetadata(
            version=EvalMetadata.get_version(),
            duration_seconds=time.monotonic() - t0,
            components_scanned=len(results),
            rules_checked=sum(len(r.rules_run) for r in results),
            invocation_source="cli",
        )

    inline_suppressed = inline_suppressed_count(results)
    notice = suppression_notice(inline_suppressed, show_suppressed)

    # -- Fix computation (shared across both branches) --
    all_findings = [d for r in results for d in r.diagnostics]
    # A finding listed by --show-suppressed was waived in the file; never auto-fix it.
    fixable_findings = [d for d in all_findings if d.fix is not None and not d.suppressed]
    fixable_count = len(fixable_findings)
    total_fixed = 0
    files_fixed = 0
    if fix:
        fix_results = apply_fixes(fixable_findings, project_root=Path(path).resolve())
        total_fixed = sum(fr.fixes_applied for fr in fix_results)
        files_fixed = sum(1 for fr in fix_results if fr.fixes_applied > 0)

    # -- Output dispatch --
    if fmt == "sarif":
        from harness_eval.output.sarif import format_sarif

        # A fetched target's finding paths are already relative to its root;
        # with no scan_root they are kept as they are.
        sarif_doc = format_sarif(
            results,
            metadata,
            scan_root=None if scan.is_remote else path,
            show_suppressed=show_suppressed,
        )
        relabel_sarif(sarif_doc, scan)
        run_props = sarif_doc["runs"][0].setdefault("properties", {})
        _inject_fix_counts(
            run_props, fixable_count, total_fixed, files_fixed, applied=fix, sarif=True
        )
        if since is not None:
            run_props["harnessEval.since"] = since
        emit_output(json_mod.dumps(sarif_doc, indent=2), output_path)
    elif fmt == "json":
        if system is not None:
            json_out = format_json(system, results)
            data = json_mod.loads(json_out)
            data["metadata"] = metadata.to_dict()
        else:
            data = {
                "schema_version": JSON_SCHEMA_VERSION,
                "results": [
                    {
                        "target": f"{r.target_type}/{r.target_name}",
                        "tokens": r.tokens,
                        "errors": r.error_count,
                        "warnings": r.warning_count,
                        "findings": [
                            {
                                "rule": d.rule_id,
                                "severity": d.severity.value,
                                "message": d.message,
                                "file": d.location.file,
                                **(
                                    {"line": d.location.start_line} if d.location.start_line else {}
                                ),
                                **finding_data_field(d),
                            }
                            for d in r.diagnostics
                        ],
                    }
                    for r in results
                ],
                "metadata": metadata.to_dict(),
            }
        data["inline_suppressed"] = inline_suppressed
        data["show_suppressed"] = show_suppressed
        _inject_fix_counts(data, fixable_count, total_fixed, files_fixed, applied=fix)
        if since is not None:
            data["since"] = since
        emit_output(json_mod.dumps(data, indent=2), output_path)
    else:
        if system is not None:
            text = (
                format_terminal(system, results, notice=notice) + "\n" + metadata.format_terminal()
            )
        else:
            total_errors = sum(r.error_count for r in results)
            total_warnings = sum(r.warning_count for r in results)
            lines_out: list[str] = []
            for r in results:
                if r.diagnostics:
                    lines_out.append(f"\n{r.target_type}/{r.target_name} ({r.tokens} tokens):")
                    for d in r.diagnostics:
                        icon = "X" if d.severity.value == "error" else "!"
                        tag = " (suppressed)" if d.suppressed else ""
                        lines_out.append(f"  [{icon}] {d.rule_id}{tag}: {d.message}")
            lines_out.append(
                f"\n{len(results)} components scanned, "
                f"{total_errors} errors, {total_warnings} warnings"
            )
            if notice:
                lines_out.append(notice)
            lines_out.append(metadata.format_terminal())
            text = "\n".join(lines_out)
        if since is not None:
            from harness_eval.since import since_terminal_line

            text = text.rstrip("\n") + "\n" + since_terminal_line(since)
        emit_output(text, output_path)

    if fmt == "terminal":
        if fix:
            if total_fixed:
                click.echo(f"\nFixed {total_fixed} issues across {files_fixed} files.")
            else:
                click.echo("\nNo auto-fixable issues found.")
        elif fixable_count > 0:
            click.echo(
                f"\n{fixable_count} of {len(all_findings)} findings are auto-fixable. "
                f"Run with --fix to apply."
            )

    if report_card_path:
        from harness_eval.output.report import format_report_card

        card = format_report_card(results)
        Path(report_card_path).write_text(json_mod.dumps(card, indent=2), encoding="utf-8")
        cert = card.get("certification", {})
        tier = cert.get("tier", "NONE")
        # In a structured format stdout is one JSON or SARIF document: the
        # summary goes to stderr there.
        to_stderr = fmt != "terminal"
        click.echo(f"\nCertification: {tier}", err=to_stderr)
        for level in ("basic", "verified", "hardened"):
            info = cert.get(level, {})
            icon = "PASS" if info.get("passed") else "FAIL"
            click.echo(f"  {level.capitalize()}: {icon} ({info.get('reason', '')})", err=to_stderr)
        click.echo(f"Report card written to {report_card_path}", err=to_stderr)

    if enforce == "off":
        return
    if enforce == "strict":
        total = sum(r.error_count + r.warning_count for r in results)
        if total > 0:
            raise SystemExit(1)
        return
    if enforce == "advisory":
        return

    if fail_on_error:
        total_errors = sum(r.error_count for r in results)
        if total_errors > 0:
            raise SystemExit(1)

    if fail_on_warning:
        total_errors = sum(r.error_count for r in results)
        total_warnings = sum(r.warning_count for r in results)
        if total_errors + total_warnings > 0:
            raise SystemExit(1)


def _inspect_single_file(target: Path, config_rules: dict[str, Any]) -> list[InspectionResult]:
    """Inspect a single file, auto-detecting its type."""
    from harness_eval.inspection.engine import (
        lint,
        lint_agent,
        lint_claude_md,
        lint_command,
        lint_harness,
        lint_hooks,
    )

    name = target.name.lower()
    if target.suffix in (".yaml", ".yml") and target.parent.name == "harness":
        from harness_eval.core.discoverers.fullsend import is_harness_file

        if is_harness_file(target):
            return [lint_harness(str(target), config_rules, source_tool="fullsend")]
    if name == "skill.md":
        return [lint(str(target.parent), config_rules)]
    elif name == "command.md":
        return [lint_command(str(target.parent), config_rules)]
    elif name == "claude.md":
        return [lint_claude_md(str(target), config_rules)]
    elif name in ("settings.json", "hooks.json"):
        return [lint_hooks(str(target), config_rules)]
    elif target.suffix == ".mdc" or name == ".cursorrules":
        return [lint_claude_md(str(target), config_rules)]
    elif target.suffix == ".toml":
        return [lint_command(str(target), config_rules)]
    elif target.suffix == ".md":
        return [lint_agent(str(target), config_rules)]
    click.echo(
        f"Warning: could not detect component type for '{target.name}'. "
        f"Expected: SKILL.md, command.md, CLAUDE.md, .mdc, .cursorrules, "
        f"settings.json, hooks.json, an agent .md file, or a harness/*.yaml file.",
        err=True,
    )
    return []
