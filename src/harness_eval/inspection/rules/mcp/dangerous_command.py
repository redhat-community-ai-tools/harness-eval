"""Flag MCP server commands that contain dangerous shell patterns.

An MCP server command runs with the same privileges as a hook and
starts automatically when the client launches.  The same patterns
flagged by ``hooks/dangerous-command`` apply here.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath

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

# Shells recognised as able to run arbitrary code via -c / /c / -Command.
_SHELL_BASENAMES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)

# Flags that introduce an inline script to the shell.
_EXEC_FLAGS: frozenset[str] = frozenset({"-c", "/c", "-Command"})

# Quick check: does a single arg string contain a pipe into a shell?
_PIPE_TO_SHELL_RE = re.compile(
    r"\|.*\b(?:bash|sh|zsh|dash|powershell|pwsh|iex)\b",  # nosec B108  # detection pattern
    re.I,
)


def _is_shell(command: str) -> bool:
    """True when *command* is a recognised shell (with or without a path)."""
    # Strip directory and .exe suffix for comparison.
    basename = PurePosixPath(command).name
    if basename.lower().endswith(".exe"):
        basename = PureWindowsPath(basename).stem
    return basename.lower() in _SHELL_BASENAMES


def _build_command_string(args: list[str], start: int) -> str:
    """Join args from *start* onward into a single shell string."""
    return " ".join(str(a) for a in args[start:] if isinstance(a, str))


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

            args: list[str] = server_def.get("args") or []
            if not isinstance(args, list):
                args = []

            # Build the string to scan.
            command_string = self._extract_command_string(command, args)
            if not command_string:
                continue

            for pattern, label in DANGEROUS_COMMAND_PATTERNS:
                if pattern.search(command_string):
                    context.report(
                        ReportDescriptor(
                            message_id="dangerous_command",
                            data={"server": server_name, "pattern": label},
                            location=loc,
                        )
                    )

    @staticmethod
    def _extract_command_string(command: str, args: list[str]) -> str:
        """Return the shell string to scan, or empty when not applicable."""
        # Case 1: shell -c "…" — combine everything after -c.
        if _is_shell(command):
            for i, arg in enumerate(args):
                if isinstance(arg, str) and arg in _EXEC_FLAGS:
                    return _build_command_string(args, i + 1)
            # Shell invoked without -c (e.g. ``bash ./run.sh``): no inline
            # code to scan.
            return ""

        # Case 2: any arg contains a pipe into a shell (regardless of command).
        for arg in args:
            if isinstance(arg, str) and _PIPE_TO_SHELL_RE.search(arg):
                return arg

        return ""
