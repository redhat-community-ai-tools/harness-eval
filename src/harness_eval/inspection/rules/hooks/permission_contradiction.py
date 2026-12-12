"""Flag permissions.allow entries that permissions.deny also matches.

Claude Code evaluates deny before allow, so an entry that appears in both
lists, or an allow entry covered by a broader deny pattern, is dead
configuration: the author believes something is permitted and it is not.
The condition is decidable from the settings file alone.
"""

from __future__ import annotations

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.hooks._permissions import entry_covers, permission_lists
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)


def deny_covers_allow(deny: str, allow: str) -> bool:
    """Return True when the deny entry matches everything the allow entry permits."""
    return entry_covers(deny, allow, strict=True)


class HooksPermissionContradiction:
    meta = RuleMeta(
        id="hooks/permission-contradiction",
        tier="gating",
        effect="block",
        default_severity=Severity.WARNING,
        fixable=False,
        description=(
            "Flag permissions.allow entries that a permissions.deny entry also matches,"
            " because deny takes precedence and the allow is dead configuration"
        ),
        category=RuleCategory.CROSS_COMPONENT,
        messages={
            "contradiction": (
                "permissions.allow entry '{{allow}}' is covered by permissions.deny"
                " entry '{{deny}}'. Deny wins, so the allow has no effect."
            ),
        },
        target_type=ComponentType.HOOKS,
        tools=("claude",),
        default_suggestion="Remove the allow entry or narrow the deny entry so they do not overlap.",
    )

    def create(self, context: RuleContext) -> None:
        hooks_data = context.hooks
        if hooks_data is None:
            return
        if context.source_tool is not None and context.source_tool != "claude":
            return
        lists = permission_lists(hooks_data.raw_content)
        if lists is None:
            return
        allow, deny = lists["allow"], lists["deny"]
        if not allow or not deny:
            return  # absent, empty, or not a JSON array

        loc = Location(file=hooks_data.file_path)
        for a in allow:
            for d in deny:
                if deny_covers_allow(d, a):
                    context.report(
                        ReportDescriptor(
                            message_id="contradiction",
                            data={"allow": a, "deny": d},
                            location=loc,
                        )
                    )
                    break
