"""Flag MCP server commands that contain dangerous shell patterns.

An MCP server command runs with the same privileges as a hook and
starts automatically when the client launches.  The same patterns
flagged by ``hooks/dangerous-command`` apply here.
"""

from __future__ import annotations

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.mcp._shared import extract_servers, parse_config
from harness_eval.inspection.rules.security._shared import DANGEROUS_COMMAND_PATTERNS
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)


def _command_line(command: str, args: list[object]) -> str:
    """The whole launch line: the command followed by its string arguments.

    The full line is scanned, not only what follows a shell's ``-c``, so a
    pattern is also found behind a wrapper (``env bash -c ...``,
    ``docker run ... sh -c ...``), when the command is the dangerous program
    itself (``rm`` with ``-rf`` in ``args``), and when the whole line was
    written into ``command``.
    """
    return " ".join([command, *(a for a in args if isinstance(a, str))])


class McpDangerousCommand:
    meta = RuleMeta(
        id="mcp/dangerous-command",
        effect="signal",
        default_severity=Severity.ERROR,
        fixable=False,
        description="Flag MCP server commands containing dangerous shell patterns",
        category=RuleCategory.SECURITY,
        messages={
            "dangerous_command": (
                "MCP server '{{server}}' contains dangerous command: '{{pattern}}'"
            ),
        },
        target_type=ComponentType.MCP_CONFIG,
        default_suggestion="Replace the dangerous command with a safer alternative.",
    )

    def create(self, context: RuleContext) -> None:
        raw, path = context.source_text()
        if not raw or not raw.strip():
            return

        data, _ = parse_config(raw)
        if not isinstance(data, dict):
            return

        servers = extract_servers(data)
        if not isinstance(servers, dict):
            return

        loc = Location(file=path)

        for server_name, server_def in servers.items():
            if not isinstance(server_def, dict):
                continue

            command = server_def.get("command")
            if not isinstance(command, str) or not command:
                continue

            args: list[object] = server_def.get("args") or []
            if not isinstance(args, list):
                args = []

            command_string = _command_line(command, args)

            for pattern, label in DANGEROUS_COMMAND_PATTERNS:
                if pattern.search(command_string):
                    context.report(
                        ReportDescriptor(
                            message_id="dangerous_command",
                            data={"server": server_name, "pattern": label},
                            location=loc,
                        )
                    )
