"""harness-eval-security command."""

from __future__ import annotations

import json as json_mod
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import click

from harness_eval.cli import cli
from harness_eval.cli._helpers import (
    apply_since,
    emit_output,
    exclude_option,
    llm_options,
    scan_limit_options,
    scan_limits_from,
    show_suppressed_option,
    since_option,
    suppression_notice,
)
from harness_eval.cli._target import (
    ScanTargetType,
    is_remote_target,
    open_target,
    reject_for_fetched_target,
    relabel_results,
    relabel_sarif,
    subdir_option,
)
from harness_eval.core.setup import discover_setup
from harness_eval.core.types import ParsedComponent
from harness_eval.inspection.types import (
    AdjudicatedFinding,
    Finding,
    InspectionResult,
    Severity,
    finding_data_field,
)
from harness_eval.output.metadata import EvalMetadata
from harness_eval.output.schema import JSON_SCHEMA_VERSION
from harness_eval.rubric.output import format_rubric_issue_lines, rubric_issue_to_dict
from harness_eval.utils.redact import redact_secrets

if TYPE_CHECKING:
    from harness_eval.rubric.types import RubricResult


@dataclass(frozen=True)
class _SecurityReport:
    setup_name: str
    risk: str
    adjudicated: bool
    results: list[InspectionResult]
    adjudication_map: dict[str, list[AdjudicatedFinding]]
    rubric_results: list[RubricResult]
    skip_notices: list[str]
    metadata: EvalMetadata
    effective_errors: int
    effective_warnings: int
    false_positive_count: int
    downgraded_count: int
    inline_suppressed: int = 0
    show_suppressed: bool = False
    since: dict[str, Any] | None = None
    secrets_verified: bool = False


def _parse_adjudication_response(
    response: str, findings: list[Finding]
) -> list[AdjudicatedFinding]:
    import json
    import re

    json_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", response)
    raw = json_match.group(1).strip() if json_match else response.strip()
    if not raw.startswith("["):
        bracket = raw.find("[")
        if bracket >= 0:
            raw = raw[bracket:]

    try:
        verdicts = json.loads(raw)
    except json.JSONDecodeError:
        return [
            AdjudicatedFinding(finding=f, verdict="CONFIRMED", reasoning="parse error")
            for f in findings
        ]

    result: list[AdjudicatedFinding] = []
    verdict_by_idx: dict[int, dict[str, str]] = {}
    for v in verdicts:
        idx = v.get("finding_index", -1)
        if isinstance(idx, int) and 0 <= idx < len(findings):
            verdict_by_idx[idx] = v

    for i, f in enumerate(findings):
        if i in verdict_by_idx:
            v = verdict_by_idx[i]
            verdict = v.get("verdict", "CONFIRMED").upper()
            if verdict not in ("CONFIRMED", "FALSE_POSITIVE", "DOWNGRADED"):
                verdict = "CONFIRMED"
            result.append(
                AdjudicatedFinding(
                    finding=f,
                    verdict=verdict,
                    reasoning=v.get("reasoning", ""),
                )
            )
        else:
            result.append(
                AdjudicatedFinding(finding=f, verdict="CONFIRMED", reasoning="not adjudicated")
            )

    return result


def _clean_results(
    results: list[InspectionResult],
) -> tuple[list[InspectionResult], list[str]]:
    """Filter out non-security and skip-notice findings. Returns (cleaned, skip_notices)."""
    skip_rules = {"security/yara-signatures", "security/cve-lookup"}
    non_security_rules = {"parser", "frontmatter/format-valid"}
    skip_notices: list[str] = []
    seen_skip: set[str] = set()

    for r in results:
        for d in r.diagnostics:
            if (
                d.rule_id in skip_rules
                and d.severity.value == "info"
                and d.message not in seen_skip
            ):
                seen_skip.add(d.message)
                skip_notices.append(d.message)

    cleaned: list[InspectionResult] = []
    for r in results:
        filtered = [
            d
            for d in r.diagnostics
            if not (d.rule_id in skip_rules and d.severity.value == "info")
            and d.rule_id not in non_security_rules
        ]
        suppressed = [d for d in r.suppressed_diagnostics if d.rule_id not in non_security_rules]
        cleaned.append(
            InspectionResult(
                target_path=r.target_path,
                target_name=r.target_name,
                tokens=r.tokens,
                target_type=r.target_type,
                diagnostics=filtered,
                rules_run=r.rules_run,
                error_count=sum(1 for d in filtered if d.severity.value == "error"),
                warning_count=sum(1 for d in filtered if d.severity.value == "warning"),
                info_count=sum(1 for d in filtered if d.severity.value == "info"),
                fixable_count=sum(1 for d in filtered if d.fix is not None),
                suppression_count=len(suppressed),
                suppressed_diagnostics=suppressed,
            )
        )
    return cleaned, skip_notices


def _assess_risk(
    results: list[InspectionResult],
    adjudicated: bool,
    adjudication_map: dict[str, list[AdjudicatedFinding]],
    total_semantic: int,
) -> tuple[str, int, int, int, int]:
    """Compute risk assessment. Returns (risk, effective_errors, effective_warnings, false_positives, downgraded)."""
    raw_errors = sum(r.error_count for r in results)
    raw_warnings = sum(r.warning_count for r in results)

    if adjudicated:
        all_adjudicated = [af for afs in adjudication_map.values() for af in afs]
        confirmed_errors = sum(
            1 for af in all_adjudicated if af.is_confirmed and af.finding.severity == Severity.ERROR
        )
        confirmed_warnings = sum(
            1
            for af in all_adjudicated
            if af.is_confirmed and af.finding.severity == Severity.WARNING
        )
        downgraded_count = sum(1 for af in all_adjudicated if af.verdict == "DOWNGRADED")
        false_positive_count = sum(1 for af in all_adjudicated if af.is_false_positive)

        effective_errors = confirmed_errors
        effective_warnings = confirmed_warnings + downgraded_count
    else:
        effective_errors = raw_errors
        effective_warnings = raw_warnings
        false_positive_count = 0
        downgraded_count = 0

    if effective_errors == 0 and effective_warnings == 0 and total_semantic == 0:
        risk = "SAFE"
    elif effective_errors == 0:
        risk = "CAUTION"
    else:
        risk = "UNSAFE"

    return risk, effective_errors, effective_warnings, false_positive_count, downgraded_count


def _format_json_security(report: _SecurityReport) -> str:
    raw_errors = sum(r.error_count for r in report.results)
    raw_warnings = sum(r.warning_count for r in report.results)
    total_semantic = sum(len(rr.issues) for rr in report.rubric_results)
    components_with_findings = [r for r in report.results if r.diagnostics]

    output: dict[str, object] = {
        "schema_version": JSON_SCHEMA_VERSION,
        "security_scan": True,
        "setup": report.setup_name,
        "risk_assessment": report.risk,
        "adjudicated": report.adjudicated,
        "components_scanned": len(report.results),
        "raw_errors": raw_errors,
        "raw_warnings": raw_warnings,
        "semantic_issues": total_semantic,
        "inline_suppressed": report.inline_suppressed,
        "show_suppressed": report.show_suppressed,
    }
    if report.adjudicated:
        output["confirmed_errors"] = report.effective_errors
        output["confirmed_warnings"] = report.effective_warnings
        output["false_positives"] = report.false_positive_count
        output["downgraded"] = report.downgraded_count

    findings_list = []
    for r in components_with_findings:
        comp_findings: dict[str, object] = {
            "component": f"{r.target_type}/{r.target_name}",
            "errors": r.error_count,
            "warnings": r.warning_count,
            "details": [],
        }
        adj_for_comp = report.adjudication_map.get(r.target_name, [])
        adj_by_msg = {af.finding.message: af for af in adj_for_comp}
        details = []
        for d in r.diagnostics:
            detail: dict[str, object] = {
                "rule": d.rule_id,
                "severity": d.severity.value,
                "message": d.message,
                **finding_data_field(d),
            }
            af = adj_by_msg.get(d.message)
            if af:
                detail["verdict"] = af.verdict
                detail["reasoning"] = af.reasoning
            details.append(detail)
        comp_findings["details"] = details
        findings_list.append(comp_findings)

    output["findings"] = findings_list
    if report.since is not None:
        output["since"] = report.since
    if report.secrets_verified:
        from harness_eval.inspection.secret_verify import verification_counts

        output["secret_verification"] = verification_counts(report.results)
    output["metadata"] = report.metadata.to_dict()
    if report.skip_notices:
        output["skipped_checks"] = report.skip_notices
    if report.rubric_results:
        output["semantic_review"] = [
            {
                "component": rr.component_name,
                "type": rr.component_type,
                "issues": [rubric_issue_to_dict(i) for i in rr.issues],
            }
            for rr in report.rubric_results
        ]
    return json_mod.dumps(output, indent=2)


def _echo_secret_verification(results: list[InspectionResult]) -> None:
    from harness_eval.inspection.secret_verify import VERIFIED, verification_counts

    counts = verification_counts(results)
    click.echo(
        f"Secret verification: {counts['verified']} verified (live), "
        f"{counts['rejected']} rejected, {counts['unknown']} unknown"
    )
    live = [
        (r, d)
        for r in results
        for d in r.diagnostics
        if d.verification and d.verification.get("state") == VERIFIED
    ]
    if live:
        click.secho(
            f"LIVE SECRETS: {len(live)} finding(s) hold a key the provider accepted. "
            "Revoke and rotate it now; removing it from the file is not enough.",
            fg="red",
            bold=True,
        )
        for r, d in live:
            click.secho(f"  {r.target_type}/{r.target_name}: {d.message}", fg="red", bold=True)
    click.echo("")


def _format_terminal_security(report: _SecurityReport) -> None:
    raw_errors = sum(r.error_count for r in report.results)
    raw_warnings = sum(r.warning_count for r in report.results)
    components_with_findings = [r for r in report.results if r.diagnostics]
    clean_count = len(report.results) - len(components_with_findings)

    from harness_eval.inspection.secret_verify import verification_tag
    from harness_eval.output.report import format_header

    click.echo(
        format_header(
            f"Security Audit: {report.setup_name}",
            **{"Components scanned": len(report.results)},
        )
    )
    if report.adjudicated:
        click.echo(f"Scanner:         {raw_errors} errors, {raw_warnings} warnings")
        click.echo(
            f"After review:    {report.effective_errors} confirmed errors, "
            f"{report.false_positive_count} false positives, "
            f"{report.downgraded_count} downgraded"
        )
    else:
        click.echo(f"Errors: {raw_errors} | Warnings: {raw_warnings}")
    click.echo(f"Risk Assessment: {report.risk}")
    suppressed_line = suppression_notice(report.inline_suppressed, report.show_suppressed)
    if suppressed_line:
        click.echo(suppressed_line)
    if report.since is not None:
        from harness_eval.since import since_terminal_line

        click.echo(since_terminal_line(report.since))
    click.echo("")

    if report.secrets_verified:
        _echo_secret_verification(report.results)

    if components_with_findings:
        click.echo("Security Findings:")
        click.echo(f"{'─' * 60}")
        for r in components_with_findings:
            parts = []
            if r.error_count:
                parts.append(f"{r.error_count} error{'s' if r.error_count != 1 else ''}")
            if r.warning_count:
                parts.append(f"{r.warning_count} warning{'s' if r.warning_count != 1 else ''}")
            status = ", ".join(parts)
            click.echo(f"  {r.target_type}/{r.target_name:<36} {status}")
            adj_for_comp = report.adjudication_map.get(r.target_name, [])
            adj_by_msg = {af.finding.message: af for af in adj_for_comp}
            for d in r.diagnostics:
                sev = "FAIL" if d.severity.value == "error" else "WARNING"
                short_rule = d.rule_id.split("/", 1)[-1]
                if d.suppressed:
                    short_rule += " (suppressed)"
                af = adj_by_msg.get(d.message)
                message = d.message
                if d.verification:
                    message = f"{message} {verification_tag(d.verification)}"
                if af and af.is_false_positive:
                    click.echo(
                        f"    {sev:<8} {short_rule}: {message}"
                        f"\n             -> FALSE POSITIVE: {af.reasoning}"
                    )
                elif af and af.verdict == "DOWNGRADED":
                    click.echo(
                        f"    {sev:<8} {short_rule}: {message}"
                        f"\n             -> DOWNGRADED: {af.reasoning}"
                    )
                else:
                    click.echo(f"    {sev:<8} {short_rule}: {message}")
        click.echo("")

    if clean_count > 0:
        click.echo(f"{clean_count}/{len(report.results)} components passed all security checks.")
        click.echo("")

    if report.rubric_results:
        click.echo("Semantic Security Review:")
        click.echo(f"{'─' * 60}")
        for rr in report.rubric_results:
            click.echo(f"  {rr.component_type}/{rr.component_name}:")
            for issue in rr.issues:
                for line in format_rubric_issue_lines(issue, indent="    "):
                    click.echo(line)
        click.echo("")

    if report.skip_notices:
        click.echo("Skipped Checks:")
        click.echo(f"{'─' * 60}")
        for notice in report.skip_notices:
            click.echo(f"  {notice}")
        click.echo("")

    click.echo(report.metadata.format_terminal())
    click.echo("")


@cli.command("harness-security")
@click.argument("path", type=ScanTargetType())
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
@click.option(
    "--review",
    is_flag=True,
    help="Also run LLM-based semantic security review (requires API key).",
)
@click.option(
    "--cve",
    "cve_lookup",
    is_flag=True,
    help="Query OSV.dev for dependency vulnerabilities (requires network access).",
)
@click.option(
    "--verify-secrets",
    is_flag=True,
    help=(
        "Check whether literal secrets found in the configuration are live "
        "(requires network access). Only recognised token formats are checked, "
        "each sent only to the provider that issued it: GitHub tokens to "
        "api.github.com, Anthropic keys (sk-ant-) to api.anthropic.com, OpenAI "
        "keys (sk-proj-) to api.openai.com. A secret is never sent anywhere "
        "else; any other value is not sent at all and is reported as unknown."
    ),
)
@llm_options
@click.option(
    "--fail-on-error",
    is_flag=True,
    help="Exit with code 1 if any errors found.",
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
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True),
    default=None,
    help="Path to baseline JSON file. Suppress baselined findings.",
)
@subdir_option
@show_suppressed_option
@since_option
@exclude_option
@scan_limit_options
def eval_setup_security(
    path: str,
    fmt: str,
    output_path: str | None,
    review: bool,
    cve_lookup: bool,
    verify_secrets: bool,
    provider: str,
    model: str | None,
    base_url: str | None,
    fail_on_error: bool,
    fail_on_warning: bool,
    user_config: str | None,
    recursive: bool,
    enforce: str | None,
    baseline_path: str | None,
    subdir: str | None,
    show_suppressed: bool,
    since_ref: str | None,
    exclude: tuple[str, ...],
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int,
    max_depth: int,
) -> None:
    """Security audit: every policy and heuristic (signal) rule plus the
    security-category block rules, with optional LLM adjudication and review.
    Heuristic findings are claims to read, not verdicts; this command never
    decides a merge on its own (see harness-autonomy). Findings that
    evaluator-ignore comments in the scanned files suppressed are counted;
    --show-suppressed lists them and counts them toward --fail-on-*.

    \b
    PATH is a local directory, a .zip file, or an https:// URL: a Git
    repository (shallow clone of the default branch) or a .zip download.
    Add --subdir to scan one directory inside a URL or zip target."""
    if enforce and (fail_on_error or fail_on_warning):
        raise click.UsageError(
            "--enforce is mutually exclusive with --fail-on-error and --fail-on-warning"
        )

    t0 = time.monotonic()
    from harness_eval.config.presets import security_rules as _security_rules
    from harness_eval.inspection.engine import inspect_setup

    limits = scan_limits_from(max_file_bytes, max_total_bytes, max_files, max_depth)
    reject_for_fetched_target(path, since=since_ref, verify_secrets=verify_secrets)
    # A fetched target (URL or zip) could suppress its own findings with
    # inline comments.  Behave as if --show-suppressed was passed so the
    # risk level, exit codes and JSON output all reflect the suppressed
    # findings.
    if is_remote_target(path):
        show_suppressed = True
    target = open_target(path, subdir, limits)
    setup = discover_setup(
        name=target.setup_name,
        path=str(target.path),
        user_config_dir=user_config,
        recursive=recursive,
        exclude=exclude,
        limits=limits,
    )
    security_rules = _security_rules()
    if cve_lookup:
        # Opting into the networked OSV check must preserve security-gate
        # semantics: actionable CVE findings participate in --fail-on-error.
        security_rules["security/cve-lookup"] = "error"
    from harness_eval.inspection.suppression import include_suppressed, inline_suppressed_count

    results = inspect_setup(setup, security_rules)
    if show_suppressed:
        results = include_suppressed(results)
    results = relabel_results(results, target)

    if baseline_path:
        import json as _json_bl

        from harness_eval.baseline import filter_baselined

        bl_data = _json_bl.loads(Path(baseline_path).read_text(encoding="utf-8"))
        results = filter_baselined(results, bl_data)

    results, skip_notices = _clean_results(results)
    inline_suppressed = inline_suppressed_count(results)

    since: dict[str, Any] | None = None
    if since_ref:
        # After _clean_results, so the skip notices of this scan survive.

        def _scan_at_ref(base: Path) -> list[InspectionResult]:
            base_setup = discover_setup(
                name=target.setup_name,
                path=str(base),
                user_config_dir=user_config,
                recursive=recursive,
                exclude=exclude,
                limits=limits,
            )
            base_results = inspect_setup(base_setup, dict(security_rules))
            # Judge both sides alike under --show-suppressed.
            return include_suppressed(base_results) if show_suppressed else base_results

        results, since = apply_since(
            results,
            target.path,
            since_ref,
            _scan_at_ref,
            exclude=exclude,
            max_file_bytes=max_file_bytes,
        )
    if verify_secrets:
        # Opt-in network check; the only place a secret leaves the machine,
        # and only to the provider that issued its format.
        from harness_eval.inspection.secret_verify import verify_results

        root = target.path.resolve()
        results = verify_results(results, root if root.is_dir() else root.parent)

    rubric_results = []
    adjudication_map: dict[str, list[AdjudicatedFinding]] = {}
    adjudicated = False

    if review:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        from harness_eval.rubric.dimensions import SECURITY_REVIEW_CATEGORIES
        from harness_eval.rubric.prompts.adjudication import (
            ADJUDICATION_SYSTEM,
            build_adjudication_prompt,
        )
        from harness_eval.rubric.scorer import RubricChecker
        from harness_eval.utils.llm import create_client, key_hint

        client = create_client(provider, model, base_url=base_url)
        checker = RubricChecker(client)
        try:
            checker._ensure_client_safe()
        except (ImportError, ValueError) as e:
            raise click.ClickException(
                f"{e}\n\nSet {key_hint(provider)} in your environment, "
                "or run `harness-eval doctor` to check setup."
            ) from None

        components_needing_adjudication = [r for r in results if r.diagnostics]
        if components_needing_adjudication:
            n = len(components_needing_adjudication)
            click.echo(
                f"  Adjudicating {n} components with findings...",
                err=True,
            )
            comp_map: dict[str, ParsedComponent] = {}
            for c in setup.components:
                key = f"{c.component_type.value}/{c.name}"
                if key not in comp_map:
                    comp_map[key] = c
            for r in components_needing_adjudication:
                comp = comp_map.get(f"{r.target_type}/{r.target_name}")
                if not comp:
                    continue
                findings_data = [
                    {
                        "rule_id": d.rule_id,
                        "severity": d.severity.value,
                        "message": redact_secrets(d.message),
                    }
                    for d in r.diagnostics
                ]
                prompt = build_adjudication_prompt(
                    r.target_type,
                    r.target_name,
                    redact_secrets(comp.content),
                    findings_data,
                )
                try:
                    response = client.generate(ADJUDICATION_SYSTEM, prompt)
                    verdicts = _parse_adjudication_response(response, r.diagnostics)
                    adjudication_map[r.target_name] = verdicts
                except Exception:
                    adjudication_map[r.target_name] = [
                        AdjudicatedFinding(
                            finding=d, verdict="CONFIRMED", reasoning="adjudication failed"
                        )
                        for d in r.diagnostics
                    ]
            adjudicated = True

        context_parts = [
            f"[{c.component_type.value}] {c.name}: {redact_secrets(c.content)[:200]}"
            for c in setup.components
        ]
        context_text = "\n".join(context_parts)

        click.echo(f"  Semantic review: {len(setup.components)} components...", err=True)

        all_sec_results: list[RubricResult] = []
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = {
                executor.submit(
                    checker.check,
                    comp.component_type.value,
                    comp.name,
                    comp.content,
                    context_text,
                    SECURITY_REVIEW_CATEGORIES,
                ): comp
                for comp in setup.components
            }
            for future in as_completed(futures):
                try:
                    all_sec_results.append(future.result())
                except Exception as e:
                    err_name = type(e).__name__
                    if (
                        "Auth" in err_name
                        or "Unauthorized" in err_name
                        or "401" in str(e)
                        or isinstance(e, PermissionError)
                    ):
                        raise click.ClickException(
                            f"Authentication failed: {e}\n\n"
                            f"Check that {key_hint(provider)} is valid, "
                            "or run `harness-eval doctor`."
                        ) from None
                    raise

        for rr in all_sec_results:
            if rr.issues:
                rubric_results.append(rr)
        unreviewed = sorted(rr.component_name for rr in all_sec_results if not rr.reviewed)
        if unreviewed:
            skip_notices.append(
                f"Semantic review skipped for {len(unreviewed)} component(s), "
                f"the reviewer's response could not be read: {', '.join(unreviewed)}"
            )

    total_semantic = sum(len(rr.issues) for rr in rubric_results)
    risk, effective_errors, effective_warnings, false_positive_count, downgraded_count = (
        _assess_risk(results, adjudicated, adjudication_map, total_semantic)
    )

    sec_metadata = EvalMetadata(
        version=EvalMetadata.get_version(),
        duration_seconds=time.monotonic() - t0,
        components_scanned=len(results),
        invocation_source="cli",
    )
    if review:
        sec_metadata.provider = provider
        sec_metadata.model = client.model
        sec_metadata.llm_calls_total = client.calls_total
        sec_metadata.llm_calls_succeeded = client.calls_succeeded

    report = _SecurityReport(
        setup_name=setup.name,
        risk=risk,
        adjudicated=adjudicated,
        results=results,
        adjudication_map=adjudication_map,
        rubric_results=rubric_results,
        skip_notices=skip_notices,
        metadata=sec_metadata,
        effective_errors=effective_errors,
        effective_warnings=effective_warnings,
        false_positive_count=false_positive_count,
        downgraded_count=downgraded_count,
        inline_suppressed=inline_suppressed,
        show_suppressed=show_suppressed,
        since=since,
        secrets_verified=verify_secrets,
    )

    if fmt == "sarif":
        from harness_eval.output.sarif import format_sarif

        sarif_doc = relabel_sarif(
            format_sarif(results, sec_metadata, show_suppressed=show_suppressed), target
        )
        if since is not None:
            sarif_doc["runs"][0].setdefault("properties", {})["harnessEval.since"] = since
        emit_output(json_mod.dumps(sarif_doc, indent=2), output_path)
    elif fmt == "json":
        emit_output(_format_json_security(report), output_path)
    else:
        _format_terminal_security(report)

    if enforce == "off":
        return
    if enforce == "strict":
        if effective_errors + effective_warnings > 0:
            raise SystemExit(1)
        return
    if enforce == "advisory":
        return

    if fail_on_error and effective_errors > 0:
        raise SystemExit(1)
    if fail_on_warning and (effective_errors + effective_warnings) > 0:
        raise SystemExit(1)
