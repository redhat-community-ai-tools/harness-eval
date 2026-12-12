from __future__ import annotations

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.security._shared import DANGEROUS_COMMAND_PATTERNS
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)


class HooksDangerousCommand:
    meta = RuleMeta(
        id="hooks/dangerous-command",
        effect="signal",
        default_severity=Severity.ERROR,
        fixable=False,
        description="Flag hooks containing dangerous shell commands",
        category=RuleCategory.SECURITY,
        messages={
            "dangerous_command": "Hook for event '{{event}}' contains dangerous command: '{{pattern}}'",
        },
        target_type=ComponentType.HOOKS,
        default_suggestion="Replace the dangerous command with a safer alternative.",
    )

    def create(self, context: RuleContext) -> None:
        hooks_data = context.hooks
        if hooks_data is None:
            return

        for hook in hooks_data.hooks:
            event = hook.get("event", "unknown")
            command = hook.get("command", "")
            if not command:
                continue

            loc = Location(file=hooks_data.file_path)

            for pattern, label in DANGEROUS_COMMAND_PATTERNS:
                if pattern.search(command):
                    context.report(
                        ReportDescriptor(
                            message_id="dangerous_command",
                            data={"event": event, "pattern": label},
                            location=loc,
                        )
                    )
