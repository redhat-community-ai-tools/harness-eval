"""Tests for hooks/permission-prompt-disabled rule."""

from __future__ import annotations

from harness_eval.inspection.engine import lint_hooks
from tests.inspection.rules.hooks._helpers import _settings


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestPermissionPromptDisabled:
    def test_all_project_mcp_servers_is_a_warning_about_servers_only(self, tmp_path):
        path = _settings(tmp_path, {"enableAllProjectMcpServers": True})
        result = lint_hooks(path, {"hooks/permission-prompt-disabled": "error"})
        diags = _diags(result, "hooks/permission-prompt-disabled")
        assert len(diags) == 1
        assert diags[0].severity.value == "info"
        assert "Tool permission prompts are not affected" in diags[0].message

    def test_bypass_permissions_message_is_version_dated(self, tmp_path):
        path = _settings(tmp_path, {"permissions": {"defaultMode": "bypassPermissions"}})
        result = lint_hooks(path, {"hooks/permission-prompt-disabled": "error"})
        diags = _diags(result, "hooks/permission-prompt-disabled")
        assert len(diags) == 1
        assert diags[0].severity.value == "error"
        assert "v2.1.257" in diags[0].message
