from __future__ import annotations

import re
from pathlib import Path

from harness_eval.core.types import ComponentType
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)

# Match /Users/<name>/ or /home/<name>/ with literal name (not variable/placeholder)
_UNIX_PATH_RE = re.compile(r"(?:/Users/|/home/)([A-Za-z][\w.-]*)/")
# Match C:\Users\<name>\ or C:/Users/<name>/
_WIN_PATH_RE = re.compile(r"[Cc]:[/\\]Users[/\\]([A-Za-z][\w.-]*)[/\\]")

# User segments that do not name one person's machine. Compared lower-case.
#   - placeholders a reader is meant to replace (``/Users/yourname/``);
#   - accounts that exist under the same name on every machine of their kind:
#     the CI ``runner`` and the directories every macOS and Windows install
#     has (``/Users/Shared``, ``C:\Users\Public``, ``C:\Users\Default``).
_PLACEHOLDER_NAMES = frozenset(
    {
        "user",
        "username",
        "user-name",
        "user_name",
        "you",
        "me",
        "name",
        "yourname",
        "your-name",
        "your_name",
        "youruser",
        "your-user",
        "your_user",
        "yourusername",
        "your-username",
        "your_username",
        "myname",
        "myuser",
        "myusername",
        "someone",
        "somebody",
        "example",
        "placeholder",
    }
)
_SHARED_NAMES = frozenset({"runner", "shared", "public", "default"})
# ``xxx``, ``XXXX``: a run of one filler letter.
_FILLER_RE = re.compile(r"x{2,}", re.I)


def _is_generic_name(name: str) -> bool:
    """True when the user segment is a placeholder or a shared account."""
    lowered = name.lower()
    return (
        lowered in _PLACEHOLDER_NAMES
        or lowered in _SHARED_NAMES
        or _FILLER_RE.fullmatch(lowered) is not None
    )


def _extract_code_regions(content: str) -> list[tuple[int, str]]:
    """Code regions of *content* as ``(offset, text)`` pairs.

    Fenced code blocks, inline code spans and the YAML frontmatter. The offset
    is where the region starts in *content*, so a match can be given a line.
    """
    regions: list[tuple[int, str]] = []

    # Fenced code blocks
    for m in re.finditer(r"```[^\n]*\n(.*?)```", content, re.DOTALL):
        regions.append((m.start(1), m.group(1)))

    # Inline code spans (backtick-delimited)
    for m in re.finditer(r"`([^`]+)`", content):
        regions.append((m.start(1), m.group(1)))

    # YAML frontmatter values (between --- markers at start)
    fm_match = re.match(r"^---\n(.*?)\n---", content, re.DOTALL)
    if fm_match:
        regions.append((fm_match.start(1), fm_match.group(1)))

    return regions


def _is_in_url(text: str, match_start: int) -> bool:
    """Check if the match position is inside a URL."""
    line_start = text.rfind("\n", 0, match_start) + 1
    line = text[line_start:match_start]
    return "http://" in line or "https://" in line


class HardcodedMachinePath:
    meta = RuleMeta(
        id="content/hardcoded-machine-path",
        tier="gating",
        effect="block",
        default_severity=Severity.WARNING,
        fixable=False,
        description=(
            "Flag machine-specific absolute paths that break portability"
            " (SKILL.md, the skill's other markdown files, and commands)"
        ),
        category=RuleCategory.CONTENT,
        messages={
            "hardcoded_path": (
                "Hardcoded machine-specific path '{{path}}'"
                " -- this will break on other machines."
                " Use $HOME, a relative path, or an environment variable."
            ),
        },
        target_type=(ComponentType.SKILL, ComponentType.COMMAND),
        default_suggestion="Replace the absolute path with $HOME, a relative path, or an env var.",
    )

    def create(self, context: RuleContext) -> None:
        # Each component reports its own files, so a finding is listed under
        # the skill or command that contains the path.
        skill = context.skill
        if skill is not None:
            if skill.raw_content:
                self._check_content(context, skill.raw_content, skill.skill_md_path)
            # The skill's other markdown files (references/, docs), each
            # reported against its own path.
            skill_dir = Path(skill.skill_md_path).parent
            for rel_path, file_content in skill.sub_file_contents.items():
                self._check_content(context, file_content, str(skill_dir / rel_path))
            return

        cmd = context.command
        if cmd is not None and cmd.raw_content:
            self._check_content(context, cmd.raw_content, cmd.command_md_path)

    def _check_content(self, context: RuleContext, content: str, file_path: str) -> None:
        # Only check inside code regions (fenced blocks, inline code, frontmatter)
        code_regions = _extract_code_regions(content)
        # Also check JSON content (MCP configs embedded in skill content)
        if content.strip().startswith("{"):
            code_regions.append((0, content))

        # One finding per distinct path in a file, at its first line.
        first_seen: dict[str, int] = {}
        for offset, region in code_regions:
            for pattern in (_UNIX_PATH_RE, _WIN_PATH_RE):
                for match in pattern.finditer(region):
                    if _is_generic_name(match.group(1)):
                        continue
                    if _is_in_url(region, match.start()):
                        continue
                    line = content.count("\n", 0, offset + match.start()) + 1
                    full_path = match.group(0)
                    if line < first_seen.get(full_path, line + 1):
                        first_seen[full_path] = line

        for full_path, line in sorted(first_seen.items(), key=lambda item: (item[1], item[0])):
            context.report(
                ReportDescriptor(
                    message_id="hardcoded_path",
                    data={"path": full_path},
                    location=Location(file=file_path, start_line=line),
                )
            )
