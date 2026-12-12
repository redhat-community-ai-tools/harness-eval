"""Tests for mcp/endpoint-integrity rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_mcp_config


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestEndpointIntegrity:
    def test_mcp_command_relative_to_config_directory(self, tmp_path: Path) -> None:
        plugin = tmp_path / "plugins" / "p"
        (plugin / "scripts").mkdir(parents=True)
        (plugin / "scripts" / "launch.sh").write_text("#!/bin/sh\n")
        cfg = plugin / ".mcp.json"
        cfg.write_text(json.dumps({"mcpServers": {"s": {"command": "./scripts/launch.sh"}}}))
        result = lint_mcp_config(str(cfg), {"mcp/endpoint-integrity": "error"})
        assert _diags(result, "mcp/endpoint-integrity") == []

    def test_private_host_is_informational(self):
        from harness_eval.inspection.rules.mcp.endpoint_integrity import _is_private_host

        assert _is_private_host("odoo-rpc-mcp")
        assert _is_private_host("10.0.0.5")
        assert _is_private_host("box.internal")
        assert not _is_private_host("api.example.org")

    def test_bin_dir_is_a_build_output(self, tmp_path):
        p = tmp_path / ".mcp.json"
        p.write_text(json.dumps({"mcpServers": {"gws": {"command": "./bin/gws-mcp"}}}))
        result = lint_mcp_config(str(p), {"mcp/endpoint-integrity": "error"})
        assert _diags(result, "mcp/endpoint-integrity") == []
