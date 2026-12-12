"""Tests for deprecated MCP rules (mcp/suspicious-endpoint, mcp/no-wildcard-tools)."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_mcp_config


class TestMcpSuspiciousEndpoint:
    def test_public_url_clean(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"prod": {"url": "https://api.example.com/mcp"}}}))
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0

    def test_localhost_not_flagged(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"local": {"url": "http://localhost:3000/mcp"}}}))
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0

    def test_127_not_flagged(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"loopback": {"url": "http://127.0.0.1:8080"}}}))
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0

    def test_private_10_not_intrinsically_suspicious(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps({"mcpServers": {"internal": {"url": "http://10.0.1.5:9090/api"}}})
        )
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0

    def test_private_192_168_not_intrinsically_suspicious(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"home": {"url": "http://192.168.1.100:8080"}}}))
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0

    def test_private_172_not_intrinsically_suspicious(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"docker": {"url": "http://172.17.0.2:3000"}}}))
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0

    def test_command_server_not_flagged(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps({"mcpServers": {"local": {"command": "node", "args": ["server.js"]}}})
        )
        result = lint_mcp_config(str(mcp), {"mcp/suspicious-endpoint": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/suspicious-endpoint"]
        assert len(diags) == 0


class TestMcpNoWildcardTools:
    def test_with_tools_clean(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "srv": {
                            "command": "node",
                            "args": ["server.js"],
                            "tools": ["read", "write"],
                        }
                    }
                }
            )
        )
        result = lint_mcp_config(str(mcp), {"mcp/no-wildcard-tools": "info"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/no-wildcard-tools"]
        assert len(diags) == 0

    def test_with_allowed_tools_clean(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "srv": {
                            "command": "node",
                            "args": ["server.js"],
                            "allowedTools": ["read"],
                        }
                    }
                }
            )
        )
        result = lint_mcp_config(str(mcp), {"mcp/no-wildcard-tools": "info"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/no-wildcard-tools"]
        assert len(diags) == 0

    def test_absent_nonportable_allowlist_is_clean(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps({"mcpServers": {"srv": {"command": "node", "args": ["server.js"]}}})
        )
        result = lint_mcp_config(str(mcp), {"mcp/no-wildcard-tools": "info"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/no-wildcard-tools"]
        assert len(diags) == 0
