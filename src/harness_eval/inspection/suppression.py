from __future__ import annotations

import logging
import re
from pathlib import PurePath
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from harness_eval.inspection.types import InspectionResult

logger = logging.getLogger(__name__)

_FILE_WIDE_RE = re.compile(r"<!--\s*evaluator-ignore:\s*([\w/,\s-]+)\s*-->", re.IGNORECASE)
_NEXT_LINE_RE = re.compile(
    r"<!--\s*evaluator-ignore-next-line:\s*([\w/,\s-]+)\s*-->", re.IGNORECASE
)

# Hash-comment variants for YAML and TOML files.
_HASH_FILE_WIDE_RE = re.compile(r"#\s*evaluator-ignore:\s*([\w/,\s-]+)", re.IGNORECASE)
_HASH_NEXT_LINE_RE = re.compile(r"#\s*evaluator-ignore-next-line:\s*([\w/,\s-]+)", re.IGNORECASE)

_HASH_COMMENT_EXTENSIONS = frozenset({".yaml", ".yml", ".toml"})


def _find_hash_comment(line: str) -> int:
    """Return the index of the first ``#`` that starts a comment, or -1.

    A ``#`` inside a single- or double-quoted string is not a comment.
    Backslash escapes are honoured inside double-quoted strings (YAML and
    TOML basic strings).  Single-quoted strings use no backslash escaping
    in either format.

    **Limitation:** this function processes each line in isolation.  It has
    no awareness of YAML block scalar context (``|`` or ``>``) or TOML
    multi-line basic/literal strings (triple-quoted).  A ``#`` on a
    continuation line inside such constructs would be treated as a comment
    start.  Practical impact is very low: the ``evaluator-ignore`` pattern
    is highly specific and unlikely to appear in block-scalar or
    triple-quoted content by accident.
    """
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and in_double:
            i += 2  # skip escaped character in double-quoted string
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_single and not in_double:
            return i
        i += 1
    return -1


def _extract_rule_ids(match: re.Match[str]) -> set[str]:
    """Split the captured group into individual rule IDs."""
    return {r.strip() for r in match.group(1).split(",")}


def parse_suppressions(
    raw_content: str,
    file_path: str = "",
) -> dict[int | None, set[str]]:
    """Parse suppression comments from file content.

    Returns a dict mapping:
      - line number (1-indexed) -> set of suppressed rule IDs (next-line suppression)
      - None -> set of suppressed rule IDs (file-wide suppression)

    Comment syntax is chosen by file extension:

    * ``.yaml``, ``.yml``, ``.toml``: ``# evaluator-ignore: rule/id``
      and ``# evaluator-ignore-next-line: rule/id``.  A ``#`` inside a
      quoted string is not treated as a comment.
    * All other files (Markdown, etc.): the HTML-comment form
      ``<!-- evaluator-ignore: rule/id -->``.
    """
    suppressions: dict[int | None, set[str]] = {}
    lines = raw_content.split("\n")
    unknown_ids: list[str] = []

    ext = PurePath(file_path).suffix.lower() if file_path else ""
    use_hash = ext in _HASH_COMMENT_EXTENSIONS

    for i, line in enumerate(lines):
        if use_hash:
            comment_start = _find_hash_comment(line)
            if comment_start < 0:
                continue
            comment_text = line[comment_start:]

            file_match = _HASH_FILE_WIDE_RE.match(comment_text)
            if file_match:
                rule_ids = _extract_rule_ids(file_match)
                suppressions.setdefault(None, set()).update(rule_ids)
                unknown_ids.extend(rule_ids)
                continue

            next_line_match = _HASH_NEXT_LINE_RE.match(comment_text)
            if next_line_match:
                rule_ids = _extract_rule_ids(next_line_match)
                target_line = i + 2  # 1-indexed, next line
                suppressions.setdefault(target_line, set()).update(rule_ids)
                unknown_ids.extend(rule_ids)
        else:
            file_match = _FILE_WIDE_RE.search(line)
            if file_match:
                rule_ids = _extract_rule_ids(file_match)
                suppressions.setdefault(None, set()).update(rule_ids)
                unknown_ids.extend(rule_ids)
                continue

            next_line_match = _NEXT_LINE_RE.search(line)
            if next_line_match:
                rule_ids = _extract_rule_ids(next_line_match)
                target_line = i + 2  # 1-indexed, next line
                suppressions.setdefault(target_line, set()).update(rule_ids)
                unknown_ids.extend(rule_ids)

    _warn_unknown_rule_ids(unknown_ids, file_path)

    return suppressions


def _warn_unknown_rule_ids(rule_ids: list[str], file_path: str) -> None:
    """Log warnings for suppressed rule IDs that don't match any registered rule."""
    from harness_eval.inspection.registry import DEPRECATED_RULES, get_rule, suggest_rule_id

    for rule_id in rule_ids:
        if get_rule(rule_id) is not None or rule_id in DEPRECATED_RULES:
            continue
        suggestions = suggest_rule_id(rule_id)
        location = f" in {file_path}" if file_path else ""
        if suggestions:
            logger.warning(
                "Suppression references unknown rule '%s'%s. Did you mean: %s?",
                rule_id,
                location,
                ", ".join(suggestions),
            )
        else:
            logger.warning(
                "Suppression references unknown rule '%s'%s.",
                rule_id,
                location,
            )


def is_suppressed(
    suppressions: dict[int | None, set[str]],
    rule_id: str,
    line: int | None,
) -> bool:
    """Check if a rule is suppressed at a given line."""
    file_wide = suppressions.get(None, set())
    if rule_id in file_wide:
        return True

    if line is not None:
        line_specific = suppressions.get(line, set())
        if rule_id in line_specific:
            return True

    return False


def inline_suppressed_count(results: list[InspectionResult]) -> int:
    """How many findings inline ``evaluator-ignore`` comments hid across *results*."""
    return sum(r.suppression_count for r in results)


def include_suppressed(results: list[InspectionResult]) -> list[InspectionResult]:
    """Results with the inline-suppressed findings merged back into ``diagnostics``.

    The merged findings keep ``suppressed=True`` so every output format can
    mark them, and they count toward the error, warning and info totals, so
    ``--fail-on-*`` and the autonomy verdict see them. ``suppression_count``
    is kept, so the report can still say how many were suppressed.
    """
    from harness_eval.inspection.types import InspectionResult, Severity

    merged: list[InspectionResult] = []
    for r in results:
        if not r.suppressed_diagnostics:
            merged.append(r)
            continue
        diags = [*r.diagnostics, *r.suppressed_diagnostics]
        merged.append(
            InspectionResult(
                target_path=r.target_path,
                target_name=r.target_name,
                tokens=r.tokens,
                target_type=r.target_type,
                diagnostics=diags,
                rules_run=r.rules_run,
                error_count=sum(1 for d in diags if d.severity == Severity.ERROR),
                warning_count=sum(1 for d in diags if d.severity == Severity.WARNING),
                info_count=sum(1 for d in diags if d.severity == Severity.INFO),
                # --fix never applies to a shown-suppressed finding, so it is not fixable here.
                fixable_count=sum(1 for d in diags if d.fix is not None and not d.suppressed),
                suppression_count=r.suppression_count,
                suppressed_diagnostics=list(r.suppressed_diagnostics),
            )
        )
    return merged
