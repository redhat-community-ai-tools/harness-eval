from __future__ import annotations

from harness_eval.core.types import ComponentType
from harness_eval.inspection.rules.mcp._shared import extract_servers, has_transport, parse_config
from harness_eval.inspection.types import (
    Location,
    ReportDescriptor,
    RuleCategory,
    RuleContext,
    RuleMeta,
    Severity,
)


def _is_registry_manifest(data: dict[str, object]) -> bool:
    """A server.json-style manifest (name, version, tools/packages) saved under
    the .mcp.json name describes a server; it does not configure a client."""
    keys = set(data)
    return (
        "name" in keys
        and ("version" in keys or "tools" in keys or "packages" in keys)
        and not ({"command", "url", "args"} & keys)
    )


class McpValidConfig:
    meta = RuleMeta(
        id="mcp/valid-config",
        tier="gating",
        effect="block",
        default_severity=Severity.WARNING,
        fixable=False,
        description="Validate MCP configuration file structure",
        category=RuleCategory.STRUCTURAL,
        messages={
            "invalid_json": "MCP config is not valid JSON: {{error}}",
            "not_object": "MCP config root must be a JSON object",
            "missing_servers": "MCP config has no 'mcpServers', 'servers', or 'mcp' key",
            "servers_not_object": "MCP servers must be a JSON object, got {{actual_type}}",
            "server_no_transport": "Server '{{name}}' has no 'command' (stdio) or 'url' (HTTP/SSE)",
            "args_not_array": "Server '{{name}}': 'args' must be an array, got {{actual_type}}",
            "env_not_object": "Server '{{name}}': 'env' must be an object, got {{actual_type}}",
        },
        target_type=ComponentType.MCP_CONFIG,
        default_suggestion="Fix the MCP config file to match the expected JSON structure.",
    )

    def create(self, context: RuleContext) -> None:
        raw, path = context.source_text()
        if not raw or not raw.strip():
            return

        loc = Location(file=path)

        data, _non_json = parse_config(raw)
        if data is None:
            context.report(
                ReportDescriptor(
                    message_id="invalid_json",
                    data={"error": "expected JSON, JSONC, or TOML"},
                    location=loc,
                )
            )
            return

        if not isinstance(data, dict):
            context.report(ReportDescriptor(message_id="not_object", location=loc))
            return
        if not data:
            return  # an empty {} placeholder declares nothing and breaks nothing

        servers = extract_servers(data)
        if servers is None:
            if _is_registry_manifest(data):
                return  # an MCP registry server manifest, not a client configuration
            context.report(ReportDescriptor(message_id="missing_servers", location=loc))
            return

        if not isinstance(servers, dict):
            context.report(
                ReportDescriptor(
                    message_id="servers_not_object",
                    data={"actual_type": type(servers).__name__},
                    location=loc,
                )
            )
            return

        for name, server_def in servers.items():
            if not isinstance(server_def, dict):
                continue

            if not has_transport(server_def):
                context.report(
                    ReportDescriptor(
                        message_id="server_no_transport",
                        data={"name": name},
                        location=loc,
                    )
                )

            args = server_def.get("args")
            if args is not None and not isinstance(args, list):
                context.report(
                    ReportDescriptor(
                        message_id="args_not_array",
                        data={"name": name, "actual_type": type(args).__name__},
                        location=loc,
                    )
                )

            command = server_def.get("command")
            if command is not None and not isinstance(command, (str, list)):
                context.report(
                    ReportDescriptor(
                        message_id="server_no_transport",
                        data={"name": name},
                        location=loc,
                    )
                )

            env = server_def.get("env")
            if env is not None and not isinstance(env, dict):
                context.report(
                    ReportDescriptor(
                        message_id="env_not_object",
                        data={"name": name, "actual_type": type(env).__name__},
                        location=loc,
                    )
                )
