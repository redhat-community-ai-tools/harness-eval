"""Scan targets for the CLI: a local path, a ``.zip`` file, or an https URL.

``ScanTargetType`` validates the argument without touching the network.
``open_target`` fetches a remote or zip target into a temporary directory
that lives as long as the running command, and ``relabel_results`` rewrites
finding paths so reports name the original target, never the temporary copy.
"""

from __future__ import annotations

import os
from dataclasses import replace
from typing import Any

import click

from harness_eval.core.remote import (
    RemoteTargetError,
    ScanTarget,
    looks_like_scp,
    looks_like_url,
    open_scan_target,
    target_kind,
    validate_https_url,
)
from harness_eval.core.types import ScanLimits
from harness_eval.inspection.types import Finding, InspectionResult
from harness_eval.output.provenance import ScanEvidence


class ScanTargetType(click.ParamType):  # type: ignore[type-arg]  # generic only in click>=8.2
    """A local path that must exist, or an ``https://`` URL."""

    name = "path|url"

    def __init__(self, *, file_okay: bool = True) -> None:
        self._path = click.Path(exists=True, file_okay=file_okay)

    def convert(self, value: Any, param: click.Parameter | None, ctx: click.Context | None) -> Any:
        text = os.fspath(value) if not isinstance(value, str) else value
        if looks_like_url(text):
            try:
                return validate_https_url(text)
            except RemoteTargetError as e:
                self.fail(str(e), param, ctx)
        if looks_like_scp(text) and not os.path.exists(text):
            self.fail(f"only https:// URLs are supported, not SSH addresses ({text})", param, ctx)
        return self._path.convert(text, param, ctx)


def subdir_option(func: Any) -> Any:
    """Attach ``--subdir``: a directory inside a URL or zip target to scan."""
    return click.option(
        "--subdir",
        default=None,
        metavar="DIR",
        help="Directory inside a Git URL or .zip target to scan instead of its root.",
    )(func)


def is_remote_target(path: str) -> bool:
    return target_kind(path) != "local"


def reject_for_fetched_target(path: str, **flags: Any) -> None:
    """Refuse options that need a local directory when *path* is a URL or zip.

    Each keyword is an option name in Python form (``since`` for ``--since``)
    and its value; a truthy value on a fetched target is a usage error. Runs
    before anything is downloaded.
    """
    if not is_remote_target(path):
        return
    for name, value in flags.items():
        if value:
            flag = "--" + name.replace("_", "-")
            raise click.UsageError(f"{flag} works only on a local directory, not on {path}")


def open_target(path: str, subdir: str | None, limits: ScanLimits) -> ScanTarget:
    """Fetch *path* for the life of the current Click command.

    A local directory comes back unchanged. Anything fetched is deleted when
    the command finishes, however it finishes.
    """
    if subdir and not is_remote_target(path):
        raise click.UsageError(
            "--subdir applies to a Git URL or a .zip target; pass the directory itself"
        )
    ctx = click.get_current_context()
    try:
        return ctx.with_resource(
            open_scan_target(
                path,
                subdir=subdir,
                limits=limits,
                notify=lambda msg: click.echo(msg, err=True),
            )
        )
    except RemoteTargetError as e:
        raise click.ClickException(str(e)) from e


def _relabel_finding(finding: Finding, target: ScanTarget) -> Finding:
    data = finding.data
    if data:
        data = {k: target.scrub(v) if isinstance(v, str) else v for k, v in data.items()}
    fix = finding.fix
    if fix is not None:
        fix = replace(
            fix,
            description=target.scrub(fix.description),
            replacement=target.scrub(fix.replacement) if fix.replacement else fix.replacement,
        )
    return replace(
        finding,
        location=replace(finding.location, file=target.display_path(finding.location.file)),
        message=target.scrub(finding.message),
        suggestion=target.scrub(finding.suggestion) if finding.suggestion else None,
        data=data,
        fix=fix,
    )


def relabel_results(results: list[InspectionResult], target: ScanTarget) -> list[InspectionResult]:
    """Rewrite temporary paths in *results*: files become relative to the
    scanned root. A local target is returned unchanged."""
    if not target.is_remote:
        return results
    return [
        replace(
            r,
            target_path=target.display_path(r.target_path),
            diagnostics=[_relabel_finding(d, target) for d in r.diagnostics],
            suppressed_diagnostics=[_relabel_finding(d, target) for d in r.suppressed_diagnostics],
        )
        for r in results
    ]


def relabel_evidence(evidence: ScanEvidence, target: ScanTarget) -> ScanEvidence:
    """Name the original target as the scan root. A zip has no revision of
    its own, so drop any the temporary directory's ancestors would supply."""
    if not target.is_remote:
        return evidence
    if target.kind == "git":
        return replace(evidence, scan_root=target.label)
    return replace(evidence, scan_root=target.label, vcs_revision=None, vcs_remote=None)


def relabel_sarif(doc: dict[str, Any], target: ScanTarget) -> dict[str, Any]:
    """Describe the SARIF source root as the original target, not a local
    directory (finding URIs are already relative to it)."""
    if target.is_remote:
        for run in doc.get("runs", []):
            run["originalUriBaseIds"] = {
                "%SRCROOT%": {"description": {"text": f"Contents of {target.label}"}}
            }
    return doc
