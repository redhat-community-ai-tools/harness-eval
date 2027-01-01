"""Shared CLI helpers."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

import click

from harness_eval.core.types import ScanLimits

if TYPE_CHECKING:
    from harness_eval.inspection.types import InspectionResult

_F = TypeVar("_F", bound=Callable[..., Any])

_LIMIT_OPTIONS: tuple[tuple[str, int, str], ...] = (
    ("--max-file-bytes", ScanLimits.max_file_bytes, "Largest agent-setup file to read."),
    ("--max-total-bytes", ScanLimits.max_total_bytes, "Total bytes of agent-setup files to read."),
    ("--max-files", ScanLimits.max_files, "Most agent-setup files to read."),
    ("--max-depth", ScanLimits.max_depth, "Deepest directory nesting to read."),
)


def exclude_option(func: _F) -> _F:
    """Attach ``--exclude``, shared by every command that discovers a setup."""
    return click.option(
        "--exclude",
        multiple=True,
        help="Glob patterns for files/dirs to exclude from scanning (repeatable).",
    )(func)


def show_suppressed_option(func: _F) -> _F:
    """Attach ``--show-suppressed``, shared by harness-autonomy, -lint and -security."""
    return click.option(
        "--show-suppressed",
        is_flag=True,
        help=(
            "Also report findings that evaluator-ignore comments in the scanned files "
            "suppressed, marked as suppressed. They then count toward the exit code. "
            "harness-security enables this automatically for URL and zip targets."
        ),
    )(func)


def suppression_notice(count: int, shown: bool) -> str | None:
    """The line telling a reader that the scanned files suppressed findings.

    None when nothing was suppressed. A scanned file can hide its own
    non-block findings with an inline comment, so the count is always shown.
    """
    if count <= 0:
        return None
    noun = "finding" if count == 1 else "findings"
    if shown:
        return (
            f"{count} {noun} suppressed by comments in the scanned files "
            "(listed, marked suppressed, and counted toward the exit code)"
        )
    return (
        f"{count} {noun} suppressed by comments in the scanned files "
        "(rerun with --show-suppressed to list them)"
    )


def scan_limit_options(func: _F) -> _F:
    """Attach the scan-limit options shared by every command that discovers a setup.

    The decorated command receives ``max_file_bytes``, ``max_total_bytes``,
    ``max_files`` and ``max_depth`` keyword arguments; pass them through
    ``scan_limits_from`` to build a ``ScanLimits``.
    """
    for flag, default, help_text in reversed(_LIMIT_OPTIONS):
        func = click.option(flag, type=int, default=default, show_default=True, help=help_text)(
            func
        )
    return func


def scan_limits_from(
    max_file_bytes: int, max_total_bytes: int, max_files: int, max_depth: int
) -> ScanLimits:
    return ScanLimits(
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_files=max_files,
        max_depth=max_depth,
    )


def since_option(func: _F) -> _F:
    """Attach ``--since REF``, shared by the scanning commands that can diff a revision."""
    return click.option(
        "--since",
        "since_ref",
        metavar="REF",
        default=None,
        help=(
            "Report only findings introduced since git REF (branch, tag or commit): the "
            "target is also scanned as it was at REF and findings that already existed "
            "there are hidden and counted. Combines with --baseline (applied first)."
        ),
    )(func)


def _scan_root(path: Path) -> Path:
    return path if path.is_dir() else path.parent


def apply_since(
    results: list[InspectionResult],
    target: Path,
    ref: str,
    scan: Callable[[Path], list[InspectionResult]],
    *,
    exclude: tuple[str, ...],
    max_file_bytes: int,
) -> tuple[list[InspectionResult], dict[str, Any]]:
    """Drop findings that already existed at git *ref*.

    *scan* runs the command's own pipeline (same rules, user config, limits and
    excludes) on the target as it was at *ref*. Returns the filtered results
    and the ``since`` summary (ref, revision, suppressed). A target outside a
    git repository or an unknown ref is a usage error.
    """
    from harness_eval.baseline import filter_pre_existing
    from harness_eval.since import SinceRefError, since_summary, tree_at_ref

    try:
        with tree_at_ref(target, ref, exclude=exclude, max_file_bytes=max_file_bytes) as tree:
            base_results = scan(tree.path) if tree.path.exists() else []
            filtered, dropped = filter_pre_existing(
                results, base_results, _scan_root(target), _scan_root(tree.path)
            )
            # Build the summary while the tree exists: tree.path is removed on exit.
            summary = since_summary(tree, dropped)
    except SinceRefError as e:
        raise click.UsageError(str(e)) from e
    return filtered, summary


def emit_output(text: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(text, encoding="utf-8")
    else:
        click.echo(text)


def llm_options(func: _F) -> _F:
    """Attach ``--provider``, ``--model`` and ``--base-url``, shared by every
    command that calls an LLM. ``--base-url`` applies to the ``openai``
    provider and points it at any OpenAI-compatible server."""
    from harness_eval.utils.llm import PROVIDERS

    func = click.option(
        "--base-url",
        default=None,
        help=(
            "OpenAI-compatible endpoint for --provider openai "
            "(default: $OPENAI_BASE_URL or https://api.openai.com/v1)."
        ),
    )(func)
    func = click.option("--model", default=None, help="Model name for the provider.")(func)
    func = click.option(
        "--provider",
        type=click.Choice(list(PROVIDERS)),
        default="gemini",
        show_default=True,
        help="LLM provider; 'openai' works with any OpenAI-compatible server.",
    )(func)
    return func
