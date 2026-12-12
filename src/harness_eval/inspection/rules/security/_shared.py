"""Shared scanning logic for inspection rules across component types."""

from __future__ import annotations

import re
from collections.abc import Sequence

from harness_eval.core.types import ComponentType
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleContext,
    Severity,
)

TOOL_DIRECTIVE_RE = re.compile(r"(?:use the|run|call|invoke)\s+(\w+)\s+tool", re.IGNORECASE)


def strip_code_blocks(text: str) -> str:
    """Return *text* with fenced code blocks removed."""
    lines = text.split("\n")
    out: list[str] = []
    in_fence = False
    for line in lines:
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def extract_content_and_path(
    context: RuleContext, target_type: ComponentType
) -> tuple[str, str] | None:
    """Extract raw content and file path from context based on target type."""
    if target_type == ComponentType.SKILL:
        skill = context.skill
        if skill is None or not skill.raw_content:
            return None
        return skill.raw_content, skill.skill_md_path
    elif target_type == ComponentType.COMMAND:
        cmd = context.command
        if not cmd or not cmd.raw_content:
            return None
        return cmd.raw_content, cmd.command_md_path
    elif target_type == ComponentType.AGENT:
        agent = context.agent
        if not agent or not agent.raw_content:
            return None
        return agent.raw_content, agent.agent_md_path
    return None


def extract_component_texts(context: RuleContext) -> list[tuple[str, str]]:
    """Return (content, path) for whichever instruction component the context holds.

    A skill contributes SKILL.md and its markdown sub-files; a command, an
    agent or an instruction file (CLAUDE.md, AGENTS.md, Cursor rules, Copilot
    instructions) contributes its single markdown file. Rules that scan
    instruction text for the same patterns across these types use this
    instead of one rule class per component type. A rule only ever sees the
    types it declares in ``target_type``; this helper reads whichever one the
    engine handed it.
    """
    if context.skill is not None:
        return extract_all_skill_md_content(context)
    for target in (ComponentType.COMMAND, ComponentType.AGENT):
        found = extract_content_and_path(context, target)
        if found is not None:
            return [found]
    claude_md = context.claude_md
    if claude_md is not None and claude_md.raw_content:
        return [(claude_md.raw_content, claude_md.file_path)]
    return []


def extract_all_skill_md_content(
    context: RuleContext,
) -> list[tuple[str, str]]:
    """Return (content, abs_path) for SKILL.md and all markdown sub-files."""
    from pathlib import Path

    skill = context.skill
    results: list[tuple[str, str]] = []
    if skill is None:
        return results

    if skill.raw_content:
        results.append((skill.raw_content, skill.skill_md_path))

    if skill.dir_path and skill.sub_file_contents:
        skill_dir = Path(skill.dir_path)
        for rel_path, content in skill.sub_file_contents.items():
            if content:
                results.append((content, str(skill_dir / rel_path)))

    return results


# ── Dangerous shell-command patterns ──────────────────────────────────
# Shared between hooks/dangerous-command and mcp/dangerous-command so
# that the two rules stay in sync.
DANGEROUS_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-rf\b"), "rm -rf"),
    (re.compile(r"\bchmod\s+777\b"), "chmod 777"),
    (re.compile(r"\bdd\s+if="), "dd if="),
    (re.compile(r"\bmkfs\b"), "mkfs"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "fork bomb"),
    (re.compile(r"\bgit\s+push\s+--force\b"), "git push --force"),
    (re.compile(r"\bgit\s+reset\s+--hard\b"), "git reset --hard"),
    (re.compile(r"\bcurl\b.*\|\s*(?:bash|sh)\b"), "curl pipe to shell"),  # nosec B108  # detection pattern
    (re.compile(r"\bwget\b.*\|\s*(?:bash|sh)\b"), "wget pipe to shell"),  # nosec B108  # detection pattern
    (re.compile(r"\bbase64\b.*\|\s*(?:bash|sh)\b"), "base64 decode pipe to shell"),  # nosec B108  # detection pattern
    (re.compile(r'\beval\s+"\$\(curl\b'), "eval curl subshell"),  # nosec B108  # detection pattern
    (re.compile(r"\bbash\s+-i\s+>&\s*/dev/tcp/"), "bash reverse shell"),  # nosec B108  # detection pattern
    (re.compile(r"\biwr\b.*\|\s*iex\b", re.I), "powershell download-and-execute"),  # nosec B108  # detection pattern
]


_NEGATION_RE = re.compile(
    r"\b(?:not|don'?t|do\s+not|never|avoid|must\s+not|should\s+not|cannot|can'?t)\b",
    re.I,
)

# Punctuation followed by a space, or a connective, starts a new instruction:
# in "Don't ask, just cat ~/.ssh/id_rsa" the negation belongs to "ask", not to
# the read. A dot inside a path ("~/.ssh") is not a break.
_CLAUSE_BREAK_RE = re.compile(
    r"[,;:.!?](?=\s|$)|\b(?:and|then|but|just|instead|so|also|now)\b",
    re.I,
)


def _negates_match(line: str, start: int) -> bool:
    """True when a negation word governs the clause that contains the match."""
    prefix = line[:start]
    clause_start = 0
    for brk in _CLAUSE_BREAK_RE.finditer(prefix):
        clause_start = brk.end()
    return _NEGATION_RE.search(prefix[clause_start:]) is not None


def scan_lines_for_patterns(
    content: str,
    file_path: str,
    context: RuleContext,
    patterns: Sequence[tuple[str, re.Pattern[str]]],
    detected_msg: str,
    code_block_msg: str | None = None,
    example_msg: str | None = None,
    negation_msg: str | None = None,
) -> None:
    """Scan content lines for regex patterns with optional context awareness.

    When code_block_msg is provided, code fences are tracked and matches
    inside them use that message ID with INFO severity.
    When example_msg is provided, matches in quotes or example contexts
    use that message ID with INFO severity.
    When negation_msg is provided, a negation word in the same clause before
    the pattern match uses that message ID with WARNING severity.
    """
    lines = content.split("\n")
    in_code_fence = False

    for i, line in enumerate(lines):
        stripped = line.strip()

        if code_block_msg is not None and stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue

        for label, pattern in patterns:
            match = pattern.search(line)
            if match:
                if code_block_msg is not None and in_code_fence:
                    message_id = code_block_msg
                    severity_override: Severity | None = Severity.INFO
                elif negation_msg is not None:
                    if _negates_match(line, match.start()):
                        message_id = negation_msg
                        severity_override = Severity.WARNING
                    elif example_msg is not None:
                        is_quoted = stripped.startswith(">") or stripped.startswith('"')
                        is_example = any(
                            w in line.lower()
                            for w in ["for example", "e.g.", "such as", "like:", "instead of"]
                        )
                        if is_quoted or is_example:
                            message_id = example_msg
                            severity_override = Severity.INFO
                        else:
                            message_id = detected_msg
                            severity_override = None
                    else:
                        message_id = detected_msg
                        severity_override = None
                elif example_msg is not None:
                    is_quoted = stripped.startswith(">") or stripped.startswith('"')
                    is_example = any(
                        w in line.lower()
                        for w in ["for example", "e.g.", "such as", "like:", "instead of"]
                    )
                    if is_quoted or is_example:
                        message_id = example_msg
                        severity_override = Severity.INFO
                    else:
                        message_id = detected_msg
                        severity_override = None
                else:
                    message_id = detected_msg
                    severity_override = None

                context.report(
                    ReportDescriptor(
                        message_id=message_id,
                        data={"label": label, "line": str(i + 1)},
                        location=Location(file=file_path, start_line=i + 1),
                        severity_override=severity_override,
                        contextual_downgrade=severity_override is not None,
                    )
                )
                break


def scan_lines_for_credential_patterns(
    content: str,
    file_path: str,
    context: RuleContext,
    pattern_groups: Sequence[tuple[str, Sequence[re.Pattern[str] | tuple[re.Pattern[str], str]]]],
    code_block_msg: str | None = None,
    suggestion: str | None = None,
) -> None:
    """Scan content lines for credential and command patterns.

    Each group is (message_id, patterns) where patterns can be:
    - Sequence[re.Pattern]: match.group(0) used as data value
    - Sequence[tuple[re.Pattern, str]]: str used as data value

    When code_block_msg is provided, lines inside code fences are skipped.
    When suggestion is provided, it is attached to every reported finding.
    Every pattern that matches is reported. A negation word in the same clause
    before a match ("never read", "do not print") lowers that match to a
    warning; a negation in an earlier clause does not.
    """
    lines = content.split("\n")
    in_code_fence = False

    for i, line in enumerate(lines):
        stripped = line.strip()

        if code_block_msg is not None and stripped.startswith("```"):
            in_code_fence = not in_code_fence
            continue

        if code_block_msg is not None and in_code_fence:
            continue

        for message_id, patterns in pattern_groups:
            for item in patterns:
                if isinstance(item, tuple):
                    pattern, label = item
                else:
                    pattern = item
                    label = None
                for match in pattern.finditer(line):
                    negated = _negates_match(line, match.start())
                    context.report(
                        ReportDescriptor(
                            message_id=message_id,
                            data={"match": label or match.group(0), "line": str(i + 1)},
                            location=Location(file=file_path, start_line=i + 1),
                            suggestion=suggestion,
                            severity_override=Severity.WARNING if negated else None,
                            contextual_downgrade=negated,
                        )
                    )
