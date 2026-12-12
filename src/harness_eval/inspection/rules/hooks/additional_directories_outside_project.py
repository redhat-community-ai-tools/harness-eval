"""Report ``permissions.additionalDirectories`` entries that lie outside the
project.

The setting extends the agent's file access beyond the directory it was
started in. In a committed, project-scoped settings file an entry that is an
absolute path, a home-directory path, or a relative path that climbs out of
the project gives that access to everyone who opens the repository. Whether
that is acceptable is a trust decision; that the entry reaches outside the
project is a fact read from the path itself.
"""

from __future__ import annotations

import json
import posixpath
import re

from harness_eval.core.types import ComponentType
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)

_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


def outside_project(entry: str) -> bool:
    """True when *entry* names a directory outside the project it is set in."""
    text = entry.strip().replace("\\", "/")
    if not text:
        return False
    if text.startswith(("/", "~", "$HOME", "${HOME}")) or _DRIVE_RE.match(entry.strip()):
        return True
    normalized = posixpath.normpath(text)
    return normalized == ".." or normalized.startswith("../")


class HooksAdditionalDirectoriesOutsideProject:
    meta = RuleMeta(
        id="hooks/additional-directories-outside-project",
        tier="provisional",
        effect="policy",
        default_severity=Severity.WARNING,
        fixable=False,
        description=(
            "Report permissions.additionalDirectories entries in project settings that"
            " point outside the project"
        ),
        category=RuleCategory.SECURITY,
        messages={
            "outside": (
                "permissions.additionalDirectories includes '{{dir}}', which is outside"
                " this project. The agent gets file access there for every user who"
                " opens the repository."
            ),
        },
        target_type=ComponentType.HOOKS,
        tools=("claude",),
        default_suggestion=(
            "Remove the entry from project-scoped settings, or keep it in user-scoped"
            " settings where it applies only to the person who chose it."
        ),
    )

    def create(self, context: RuleContext) -> None:
        hooks_data = context.hooks
        if hooks_data is None:
            return
        if context.source_tool is not None and context.source_tool != "claude":
            return
        raw = hooks_data.raw_content
        try:
            data = json.loads(raw) if raw and raw.strip() else None
        except (json.JSONDecodeError, ValueError):
            return
        permissions = data.get("permissions") if isinstance(data, dict) else None
        if not isinstance(permissions, dict):
            return
        directories = permissions.get("additionalDirectories")
        if not isinstance(directories, list):
            return
        for entry in dict.fromkeys(d for d in directories if isinstance(d, str)):
            if not outside_project(entry):
                continue
            pos = raw.find(json.dumps(entry))
            context.report(
                ReportDescriptor(
                    message_id="outside",
                    data={"dir": entry},
                    location=Location(
                        file=hooks_data.file_path,
                        start_line=raw.count("\n", 0, pos) + 1 if pos >= 0 else None,
                    ),
                )
            )
