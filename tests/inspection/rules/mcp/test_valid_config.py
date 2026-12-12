"""Tests for mcp/valid-config rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_mcp_config


class TestMcpValidConfig:
    def test_valid_config_no_findings(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps({"mcpServers": {"my-server": {"command": "node", "args": ["server.js"]}}})
        )
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        assert not any(d.rule_id == "mcp/valid-config" for d in result.diagnostics)

    def test_invalid_json(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text("{bad json")
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"]
        assert len(diags) == 1
        assert "not valid JSON" in diags[0].message

    def test_missing_mcp_servers_key(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"other": "stuff"}))
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"]
        assert len(diags) == 1
        assert "mcpServers" in diags[0].message

    def test_server_missing_transport(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"broken": {"args": ["--verbose"]}}}))
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"]
        assert len(diags) == 1
        assert "broken" in diags[0].message

    def test_server_with_url_passes(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps({"mcpServers": {"remote": {"url": "https://api.example.com/mcp"}}})
        )
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        assert not any(d.rule_id == "mcp/valid-config" for d in result.diagnostics)

    def test_args_not_array(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(
            json.dumps({"mcpServers": {"srv": {"command": "node", "args": "--verbose"}}})
        )
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"]
        assert len(diags) == 1
        assert "args" in diags[0].message

    def test_env_not_object(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps({"mcpServers": {"srv": {"command": "node", "env": "DEBUG=1"}}}))
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"]
        assert len(diags) == 1
        assert "env" in diags[0].message

    def test_root_not_object(self, tmp_path: Path) -> None:
        mcp = tmp_path / ".mcp.json"
        mcp.write_text(json.dumps([1, 2, 3]))
        result = lint_mcp_config(str(mcp), {"mcp/valid-config": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"]
        assert len(diags) == 1
        assert "object" in diags[0].message


class TestMcpConfigFormats:
    def test_plugin_flat_server_map_is_valid(self, tmp_path: Path) -> None:
        p = tmp_path / ".mcp.json"
        p.write_text(
            json.dumps(
                {"firebase": {"command": "npx", "args": ["-y", "firebase-tools@1.0.0", "mcp"]}}
            )
        )
        result = lint_mcp_config(str(p), {"mcp/valid-config": "warning"})
        assert [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"] == []

    def test_gemini_http_url_is_a_transport(self, tmp_path: Path) -> None:
        p = tmp_path / ".mcp.json"
        p.write_text(json.dumps({"mcpServers": {"c": {"httpUrl": "https://mcp.example/sse"}}}))
        result = lint_mcp_config(str(p), {"mcp/valid-config": "warning"})
        assert [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"] == []

    def test_jsonc_config_is_not_invalid_json(self, tmp_path: Path) -> None:
        p = tmp_path / ".mcp.json"
        p.write_text('{\n  // comment\n  "mcpServers": {"s": {"command": "x",}},\n}\n')
        result = lint_mcp_config(str(p), {"mcp/valid-config": "warning"})
        assert [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"] == []

    def test_codex_mcp_servers_key(self, tmp_path: Path) -> None:
        p = tmp_path / ".mcp.json"
        p.write_text(json.dumps({"mcp_servers": {"s": {"command": "x"}}}))
        result = lint_mcp_config(str(p), {"mcp/valid-config": "warning"})
        assert [d for d in result.diagnostics if d.rule_id == "mcp/valid-config"] == []

    def test_registry_manifest_and_empty_config_are_not_invalid(self):
        from harness_eval.inspection.rules.mcp.valid_config import _is_registry_manifest

        assert _is_registry_manifest({"name": "x", "version": "1.0", "tools": []})
        assert not _is_registry_manifest({"mcpServers": {}})
