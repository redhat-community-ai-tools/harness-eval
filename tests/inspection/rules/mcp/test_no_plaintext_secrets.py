"""Tests for mcp/no-plaintext-secrets rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_mcp_config


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestPlaceholderTokens:
    def test_placeholder_token_with_hyphen(self, tmp_path: Path) -> None:
        cfg = tmp_path / ".mcp.json"
        cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "slack": {
                            "command": "x",
                            "env": {"SLACK_BOT_TOKEN": "xoxb-your-token-here"},
                        }
                    }
                }
            )
        )
        result = lint_mcp_config(str(cfg), {"mcp/no-plaintext-secrets": "error"})
        assert _diags(result, "mcp/no-plaintext-secrets") == []
