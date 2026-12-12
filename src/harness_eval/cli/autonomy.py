"""harness-autonomy: the deterministic check a merge policy can trust.

Runs only rules whose effect is ``block`` (a decidable configuration defect)
or ``policy`` (a decidable fact whose acceptability is a trust decision), and
only at tiers that have passed the corpus (``gating`` and ``provisional``).
Heuristic (``signal``) and quality (``advice``) rules never take part, so a
finding here is a fact about the configuration, not a pattern match.

Exit codes
----------
0  PASS             — no findings.
1  FAIL             — a block finding (a configuration defect).
2  REVIEW_REQUIRED  — policy findings only; a person or a trusted policy
                      file has to accept them.
64 USAGE_ERROR      — invalid invocation (bad path, unknown flag, missing
                      ``--policy`` file).  BSD ``EX_USAGE``.
70 INTERNAL_ERROR   — unexpected internal error.  BSD ``EX_SOFTWARE``.

Inline ``evaluator-ignore`` comments in the scanned files can hide policy
findings (never block ones). The count is always reported; with
``--show-suppressed`` those findings are listed, marked suppressed, and take
part in the verdict.

No LLM, no network, no rules loaded from the scanned tree.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json as json_mod
import sys
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import click

from harness_eval.cli import cli
from harness_eval.cli._helpers import (
    emit_output,
    exclude_option,
    scan_limit_options,
    scan_limits_from,
    show_suppressed_option,
    since_option,
    suppression_notice,
)
from harness_eval.core.types import ComponentType
from harness_eval.inspection.types import Finding, InspectionResult, Severity, finding_data_field
from harness_eval.output.schema import JSON_SCHEMA_VERSION

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_REVIEW_REQUIRED = 2
EXIT_USAGE = 64  # BSD EX_USAGE — invalid invocation (bad path, unknown flag, etc.)
EXIT_INTERNAL = 70  # BSD EX_SOFTWARE — unexpected internal error

_HARNESS_FS_RULES = ("harness/referenced-file-exists", "harness/output-schema-valid")


@dataclass(frozen=True)
class PolicyGrant:
    """One accepted policy fact from a trusted policy file."""

    rule: str
    file: str | None
    reason: str

    def covers(self, finding: Finding, scan_root: Path) -> bool:
        if finding.rule_id != self.rule:
            return False
        if self.file is None:
            return True
        path = Path(finding.location.file)
        try:
            rel = str(path.resolve().relative_to(scan_root.resolve()))
        except ValueError:
            rel = str(path)
        return fnmatch.fnmatch(rel, self.file) or fnmatch.fnmatch(path.name, self.file)


def load_policy(path: str | Path) -> tuple[list[PolicyGrant], list[str]]:
    """Read a policy file. Returns (grants, problems).

    Format (YAML or JSON)::

        accept:
          - rule: hooks/permission-prompt-disabled
            file: .claude/settings.json      # optional glob, relative to the scan root
            reason: approved by security, ticket SEC-123

    Every entry needs ``rule`` and a non-empty ``reason``. Only rules with
    effect=policy can be accepted; anything else is reported and ignored.
    """
    import yaml

    from harness_eval.inspection.registry import get_rule

    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ValueError(f"cannot read policy file {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("accept"), list):
        raise ValueError(f"policy file {path}: expected a mapping with an 'accept' list")
    grants: list[PolicyGrant] = []
    problems: list[str] = []
    for i, entry in enumerate(data["accept"]):
        if not isinstance(entry, dict) or not isinstance(entry.get("rule"), str):
            problems.append(f"policy entry {i}: needs a 'rule' string")
            continue
        rule_id = entry["rule"]
        reason = entry.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            problems.append(f"policy entry {i} ({rule_id}): needs a non-empty 'reason'")
            continue
        rule = get_rule(rule_id)
        if rule is None:
            problems.append(f"policy entry {i}: unknown rule '{rule_id}'")
            continue
        if rule.meta.effect != "policy":
            problems.append(
                f"policy entry {i}: '{rule_id}' has effect={rule.meta.effect}; "
                "only policy rules can be accepted"
            )
            continue
        file_glob = entry.get("file")
        if file_glob is not None and not isinstance(file_glob, str):
            problems.append(f"policy entry {i} ({rule_id}): 'file' must be a string")
            continue
        grants.append(PolicyGrant(rule=rule_id, file=file_glob, reason=reason.strip()))
    return grants, problems


@dataclass
class AutonomyReport:
    verdict: str
    blocking: list[Finding] = field(default_factory=list)
    policy: list[Finding] = field(default_factory=list)
    waived: list[tuple[Finding, PolicyGrant]] = field(default_factory=list)
    pre_existing: list[Finding] = field(default_factory=list)
    info: list[Finding] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    policy_problems: list[str] = field(default_factory=list)
    evidence: dict[str, Any] | None = None
    duration_seconds: float = 0.0
    no_components: bool = False
    inline_suppressed: int = 0
    show_suppressed: bool = False

    @property
    def exit_code(self) -> int:
        return {"PASS": EXIT_PASS, "FAIL": EXIT_FAIL}.get(self.verdict, EXIT_REVIEW_REQUIRED)


def _finding_dict(d: Finding) -> dict[str, Any]:
    out: dict[str, Any] = {
        "rule": d.rule_id,
        "severity": d.severity.value,
        "file": d.location.file,
        "message": d.message,
        **finding_data_field(d),
    }
    if d.location.start_line is not None:
        out["line"] = d.location.start_line
    return out


def _rule_label(d: Finding) -> str:
    return f"{d.rule_id} (suppressed)" if d.suppressed else d.rule_id


def classify(
    results: list[InspectionResult],
    grants: list[PolicyGrant],
    scan_root: Path,
    pre_existing_keys: set[tuple[str, str, str]] | None = None,
) -> AutonomyReport:
    """Sort findings into the verdict buckets.

    A finding whose key (rule, file relative to the root, message) also
    appears in *pre_existing_keys*, computed from a base checkout, is
    reported under ``pre_existing`` and does not decide the verdict: the
    change under review did not introduce it.
    """
    from harness_eval.baseline import finding_key
    from harness_eval.inspection.registry import get_rule

    report = AutonomyReport(verdict="PASS")
    for r in results:
        for d in r.diagnostics:
            if d.severity == Severity.INFO:
                report.info.append(d)
                continue
            if pre_existing_keys is not None and finding_key(d, scan_root) in pre_existing_keys:
                report.pre_existing.append(d)
                continue
            rule = get_rule(d.rule_id)
            effect = rule.meta.effect if rule is not None else "block"
            if effect == "policy":
                grant = next((g for g in grants if g.covers(d, scan_root)), None)
                if grant is not None:
                    report.waived.append((d, grant))
                else:
                    report.policy.append(d)
            else:
                report.blocking.append(d)
    if report.blocking:
        report.verdict = "FAIL"
    elif report.policy:
        report.verdict = "REVIEW_REQUIRED"
    return report


def _coverage(
    setup: Any,
    results: list[InspectionResult],
    config_rules: dict[str, str],
    baseline_suppressed: int,
    inline_suppressed: int = 0,
    inline_suppressed_shown: bool = False,
) -> dict[str, Any]:
    """What the verdict does and does not rest on."""
    from harness_eval.inspection.parsers import parse_harness
    from harness_eval.inspection.registry import get_rule
    from harness_eval.inspection.types import ParsedHarness

    components: dict[str, int] = {}
    for c in setup.components:
        components[c.component_type.value] = components.get(c.component_type.value, 0) + 1

    ran: set[str] = set()
    for r in results:
        ran.update(rr.rule_id for rr in r.rules_run)

    present = {c.component_type for c in setup.components}
    not_applicable: dict[str, list[str]] = {}
    for rid in sorted(config_rules):
        if rid in ran:
            continue
        rule = get_rule(rid)
        if rule is None:
            continue
        if not present.intersection(rule.meta.targets):
            targets = ", ".join(t.value for t in rule.meta.targets)
            reason = f"no {targets} component in the setup"
        elif rule.meta.tools:
            reason = f"only applies to {', '.join(rule.meta.tools)} components"
        else:
            reason = "no component of its type was linted"
        not_applicable.setdefault(reason, []).append(rid)

    skipped: list[dict[str, str]] = []
    for c in setup.by_type(ComponentType.HARNESS):
        # Discovery does not parse: the scan attaches payloads to its own
        # copies of the components, so read the harness here.
        parsed = c.parsed if c.parsed is not None else parse_harness(c.path, c.source_tool)
        if isinstance(parsed, ParsedHarness) and parsed.fields is not None:
            f = parsed.fields
            if not f.layer_complete:
                skipped.append(
                    {
                        "component": f"harness/{c.name}",
                        "rules": ", ".join(_HARNESS_FS_RULES),
                        "reason": (
                            "tree is one layer of a composed configuration (overlay or org "
                            "config); references resolve against other layers at dispatch time"
                        ),
                    }
                )
            elif f.base and "://" in f.base:
                skipped.append(
                    {
                        "component": f"harness/{c.name}",
                        "rules": ", ".join(_HARNESS_FS_RULES),
                        "reason": f"inherits from remote base {f.base}; resources may be remote",
                    }
                )

    return {
        "rules_selected": len(config_rules),
        "rules_run": sorted(ran & set(config_rules)),
        "not_applicable": [
            {"reason": reason, "rules": rules} for reason, rules in sorted(not_applicable.items())
        ],
        "components": dict(sorted(components.items())),
        "skipped": skipped,
        "baseline_suppressed": baseline_suppressed,
        "inline_suppressed": inline_suppressed,
        "inline_suppressed_shown": inline_suppressed_shown,
    }


def format_json(report: AutonomyReport, setup_name: str) -> str:
    out: dict[str, Any] = {
        "schema_version": JSON_SCHEMA_VERSION,
        "command": "harness-autonomy",
        "setup": setup_name,
        "verdict": report.verdict,
        "exit_code": report.exit_code,
        "blocking": [_finding_dict(d) for d in report.blocking],
        "policy": [_finding_dict(d) for d in report.policy],
        "waived": [
            {**_finding_dict(d), "accepted_by": {"file": g.file, "reason": g.reason}}
            for d, g in report.waived
        ],
        "pre_existing": [_finding_dict(d) for d in report.pre_existing],
        "info": [_finding_dict(d) for d in report.info],
        "coverage": report.coverage,
        "policy_problems": report.policy_problems,
        "evidence": report.evidence,
        "duration_seconds": round(report.duration_seconds, 3),
    }
    if report.no_components:
        out["no_components"] = True
    return json_mod.dumps(out, indent=2)


def format_terminal(report: AutonomyReport, setup_name: str) -> str:
    lines = [f"harness-autonomy: {setup_name}", f"Verdict: {report.verdict}"]
    notice = suppression_notice(report.inline_suppressed, report.show_suppressed)
    if notice:
        lines.append(notice)
    lines.append("")

    if report.no_components:
        lines.append("No components discovered. --require-components is set, so this is a FAIL.")
        lines.append("")

    def _section(title: str, items: list[Finding]) -> None:
        if not items:
            return
        lines.append(f"{title} ({len(items)}):")
        for d in items:
            where = d.location.file
            if d.location.start_line is not None:
                where = f"{where}:{d.location.start_line}"
            lines.append(f"  {_rule_label(d)}\t{where}\t{d.message}")
        lines.append("")

    _section("Blocking", report.blocking)
    _section("Policy (needs a decision)", report.policy)
    if report.waived:
        lines.append(f"Waived by policy file ({len(report.waived)}):")
        for d, g in report.waived:
            lines.append(f"  {_rule_label(d)}\t{d.location.file}\t{g.reason}")
        lines.append("")
    if report.pre_existing:
        lines.append(f"Pre-existing on the base, not counted ({len(report.pre_existing)}):")
        for d in report.pre_existing:
            lines.append(f"  {_rule_label(d)}\t{d.location.file}\t{d.message}")
        lines.append("")
    _section("Info", report.info)
    if report.policy_problems:
        lines.append("Policy file problems:")
        lines.extend(f"  {p}" for p in report.policy_problems)
        lines.append("")

    cov = report.coverage
    if cov:
        lines.append("Coverage:")
        comps = ", ".join(f"{n} {t}" for t, n in cov.get("components", {}).items()) or "none"
        lines.append(f"  components: {comps}")
        lines.append(
            f"  rules: {len(cov.get('rules_run', []))} ran of {cov.get('rules_selected', 0)} selected"
        )
        for na in cov.get("not_applicable", []):
            lines.append(f"  not applicable ({na['reason']}): {', '.join(na['rules'])}")
        for sk in cov.get("skipped", []):
            lines.append(f"  skipped {sk['rules']} on {sk['component']}: {sk['reason']}")
        if cov.get("baseline_suppressed"):
            lines.append(f"  baseline suppressed: {cov['baseline_suppressed']} finding(s)")
        lines.append("")
    if report.evidence:
        ev = report.evidence
        rev = (ev.get("vcs") or {}).get("revision") or "not a git checkout"
        lines.append("Evidence:")
        lines.append(f"  fingerprint: {ev.get('setup_fingerprint')}")
        lines.append(f"  revision: {rev}")
        lines.append(f"  rules digest: {(ev.get('rules') or {}).get('digest')}")
        since = ev.get("since")
        if since:
            lines.append(
                f"  since: {since['ref']} ({str(since['revision'])[:12]}), "
                f"{since.get('pre_existing', 0)} pre-existing finding(s) not counted"
            )
    return "\n".join(lines).rstrip() + "\n"


class _AutonomyCommand(click.Command):
    """Click command that remaps usage errors from exit 2 to 64 (EX_USAGE).

    Click exits with code 2 for any ``UsageError`` (bad path, unknown flag,
    missing file for ``--policy``).  ``harness-autonomy`` reserves exit 2 for
    ``REVIEW_REQUIRED``, so a caller that reads only the exit code cannot
    distinguish a legitimate review verdict from a broken invocation.

    This subclass intercepts usage errors and raises ``SystemExit(64)``
    instead, keeping the verdict range 0–2 unambiguous.
    """

    def make_context(
        self,
        info_name: str | None,
        args: list[str],
        parent: click.Context | None = None,
        **extra: Any,
    ) -> click.Context:
        try:
            return super().make_context(info_name, args, parent=parent, **extra)
        except click.UsageError as exc:
            exc.show()
            raise SystemExit(EXIT_USAGE) from exc

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except click.UsageError as exc:
            exc.show()
            raise SystemExit(EXIT_USAGE) from exc
        except click.ClickException as exc:
            exc.show()
            raise SystemExit(EXIT_INTERNAL) from exc
        except (click.exceptions.Exit, click.Abort):
            raise
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            raise SystemExit(EXIT_INTERNAL) from exc


@cli.command("harness-autonomy", cls=_AutonomyCommand)
@click.argument("path", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "json", "sarif"]),
    default="terminal",
    show_default=True,
)
@click.option(
    "--output",
    "output_path",
    type=click.Path(),
    default=None,
    help="Write output to a file instead of stdout.",
)
@click.option(
    "--policy",
    "policy_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help=(
        "Trusted policy file whose 'accept' entries turn matching policy findings into "
        "waived ones. Keep it outside the scanned tree or protected by CODEOWNERS."
    ),
)
@click.option(
    "--baseline",
    "baseline_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Baseline JSON file. Suppressed findings are counted in coverage, never hidden.",
)
@show_suppressed_option
@click.option(
    "--compare",
    "compare_path",
    type=click.Path(exists=True, file_okay=False),
    default=None,
    help=(
        "A checkout of the base revision. Findings that already exist there are listed as "
        "pre-existing and do not decide the verdict, so the verdict is about the change."
    ),
)
@since_option
@click.option(
    "--recursive", is_flag=True, help="Recursively search subdirectories for agent configs."
)
@click.option(
    "--require-components",
    is_flag=True,
    help=(
        "Fail when no components are discovered. Without this flag an empty scan "
        "is a PASS; with it, exit 1 FAIL so a merge policy can distinguish "
        "'nothing was evaluated' from 'everything evaluated is fine'."
    ),
)
@exclude_option
@scan_limit_options
def harness_autonomy(
    path: str,
    fmt: str,
    output_path: str | None,
    policy_path: str | None,
    baseline_path: str | None,
    compare_path: str | None,
    since_ref: str | None,
    recursive: bool,
    require_components: bool,
    show_suppressed: bool,
    exclude: tuple[str, ...],
    max_file_bytes: int,
    max_total_bytes: int,
    max_files: int,
    max_depth: int,
) -> None:
    """Decidable checks only, for an auto-merge policy.

    Runs the block and policy rules at gating and provisional tier. Exit 0
    PASS, 1 FAIL (a configuration defect), 2 REVIEW_REQUIRED (a policy fact
    nobody has accepted), 64 usage error (bad path, unknown flag), 70
    internal error. With --compare <base checkout> or --since <git ref> only
    findings the change introduced decide the verdict; the rest are listed as
    pre-existing. Policy findings hidden by evaluator-ignore comments in the
    scanned files are counted; --show-suppressed lists them and lets them
    decide the verdict.
    Never loads an LLM, the network, or rules from the scanned tree.
    """
    t0 = time.monotonic()
    if compare_path and since_ref:
        raise click.UsageError("--since and --compare are mutually exclusive; pass one base")
    from harness_eval.config.presets import autonomy_rules
    from harness_eval.core.setup import discover_setup
    from harness_eval.core.types import ScanLimitExceeded
    from harness_eval.inspection.engine import build_scan_catalog, inspect_setup
    from harness_eval.inspection.suppression import include_suppressed, inline_suppressed_count
    from harness_eval.output.provenance import collect_scan_evidence

    config_rules: dict[str, Any] = dict(autonomy_rules())
    target = Path(path)
    try:
        setup = discover_setup(
            name=target.name,
            path=path,
            recursive=recursive,
            exclude=exclude,
            limits=scan_limits_from(max_file_bytes, max_total_bytes, max_files, max_depth),
        )
    except ScanLimitExceeded as e:
        raise click.UsageError(
            f"{e}. Raise the limit with --max-file-bytes, --max-total-bytes, "
            "--max-files, or --max-depth."
        ) from e
    scan_catalog = build_scan_catalog(path, load_target_yaml=False)
    results = inspect_setup(setup, config_rules, catalog=scan_catalog)
    if show_suppressed:
        results = include_suppressed(results)
    inline_suppressed = inline_suppressed_count(results)

    baseline_suppressed = 0
    if baseline_path:
        from harness_eval.baseline import filter_baselined

        try:
            bl_data = json_mod.loads(Path(baseline_path).read_text(encoding="utf-8"))
        except (OSError, json_mod.JSONDecodeError) as e:
            raise click.UsageError(f"cannot read baseline file {baseline_path}: {e}") from e
        before = sum(len(r.diagnostics) for r in results)
        results = filter_baselined(results, bl_data)
        baseline_suppressed = before - sum(len(r.diagnostics) for r in results)

    grants: list[PolicyGrant] = []
    problems: list[str] = []
    if policy_path:
        try:
            grants, problems = load_policy(policy_path)
        except ValueError as e:
            raise click.UsageError(str(e)) from e

    pre_existing_keys: set[tuple[str, str, str]] | None = None
    compare_evidence: dict[str, Any] | None = None
    since_evidence: dict[str, Any] | None = None
    # --since materializes the base from git into a temporary directory that
    # lives only for the base scan; --compare takes an existing checkout.
    with contextlib.ExitStack() as stack:
        if since_ref:
            from harness_eval.since import SinceRefError, tree_at_ref

            try:
                ref_tree = stack.enter_context(
                    tree_at_ref(target, since_ref, exclude=exclude, max_file_bytes=max_file_bytes)
                )
            except SinceRefError as e:
                raise click.UsageError(str(e)) from e
            compare_path = str(ref_tree.path)
            since_evidence = {"ref": since_ref, "revision": ref_tree.revision}
        if compare_path:
            from harness_eval.baseline import finding_key
            from harness_eval.output.provenance import git_revision

            try:
                base_setup = discover_setup(
                    name=Path(compare_path).name,
                    path=compare_path,
                    recursive=recursive,
                    exclude=exclude,
                    limits=scan_limits_from(max_file_bytes, max_total_bytes, max_files, max_depth),
                )
            except ScanLimitExceeded as e:
                raise click.UsageError(
                    f"{e}. Raise the limit with --max-file-bytes, --max-total-bytes, "
                    "--max-files, or --max-depth."
                ) from e
            base_results = inspect_setup(
                base_setup, config_rules, catalog=build_scan_catalog(compare_path)
            )
            if show_suppressed:
                # Judge both sides alike: a finding the base also suppressed is
                # still pre-existing, not introduced by the change.
                base_results = include_suppressed(base_results)
            pre_existing_keys = {
                finding_key(d, compare_path) for r in base_results for d in r.diagnostics
            }
            if since_evidence is not None:
                since_evidence["setup_fingerprint"] = base_setup.fingerprint
                since_evidence["findings"] = len(pre_existing_keys)
            else:
                compare_evidence = {
                    "path": str(Path(compare_path).resolve()),
                    "setup_fingerprint": base_setup.fingerprint,
                    "vcs": {"revision": git_revision(compare_path)},
                    "findings": len(pre_existing_keys),
                }

    report = classify(results, grants, target, pre_existing_keys)
    if require_components and not setup.components:
        report.verdict = "FAIL"
        report.no_components = True
    report.policy_problems = problems
    report.inline_suppressed = inline_suppressed
    report.show_suppressed = show_suppressed
    report.coverage = _coverage(
        setup,
        results,
        config_rules,
        baseline_suppressed,
        inline_suppressed=inline_suppressed,
        inline_suppressed_shown=show_suppressed,
    )
    evidence = collect_scan_evidence(
        setup,
        scan_catalog,
        config_rules,
        preset="autonomy",
        excludes=exclude,
        baseline_path=baseline_path,
        baseline_suppressed=baseline_suppressed,
        inline_suppressed=inline_suppressed,
        inline_suppressed_shown=show_suppressed,
    )
    report.evidence = evidence.to_dict()
    if compare_evidence is not None:
        report.evidence["compare"] = compare_evidence
    if since_evidence is not None:
        since_evidence["pre_existing"] = len(report.pre_existing)
        report.evidence["since"] = since_evidence
    if policy_path:
        from harness_eval.output.provenance import file_digest

        report.evidence["policy"] = {"path": str(policy_path), "digest": file_digest(policy_path)}
    report.duration_seconds = time.monotonic() - t0

    if fmt == "sarif":
        from harness_eval.output.metadata import EvalMetadata
        from harness_eval.output.sarif import format_sarif

        metadata = EvalMetadata(
            version=EvalMetadata.get_version(),
            duration_seconds=report.duration_seconds,
            components_scanned=len(results),
            rules_checked=sum(len(r.rules_run) for r in results),
            invocation_source="cli",
            evidence=evidence,
        )
        sarif_doc = format_sarif(results, metadata, scan_root=path, show_suppressed=show_suppressed)
        autonomy_props: dict[str, Any] = {
            "verdict": report.verdict,
            "exit_code": report.exit_code,
            "waived": len(report.waived),
            "pre_existing": len(report.pre_existing),
            "coverage": report.coverage,
        }
        if report.no_components:
            autonomy_props["no_components"] = True
        if report.evidence.get("since"):
            autonomy_props["since"] = report.evidence["since"]
        sarif_doc["runs"][0].setdefault("properties", {})["harnessEval.autonomy"] = autonomy_props
        emit_output(json_mod.dumps(sarif_doc, indent=2), output_path)
    elif fmt == "json":
        emit_output(format_json(report, setup.name), output_path)
    else:
        emit_output(format_terminal(report, setup.name), output_path)

    if report.exit_code != EXIT_PASS:
        raise SystemExit(report.exit_code)
