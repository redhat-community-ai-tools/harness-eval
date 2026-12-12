"""Tests for hooks/matcher-matches-no-tool rule and tool name data."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_hooks
from tests.inspection.rules.hooks._helpers import _settings


class TestHookMatcherEvents:
    def _hooks(self, tmp_path: Path, event: str, matcher: str) -> str:
        return _settings(
            tmp_path,
            {
                "hooks": {
                    event: [{"matcher": matcher, "hooks": [{"type": "command", "command": "echo"}]}]
                }
            },
        )

    def test_session_start_matcher_is_not_a_tool_name(self, tmp_path: Path) -> None:
        result = lint_hooks(
            self._hooks(tmp_path, "SessionStart", "startup"),
            {"hooks/matcher-matches-no-tool": "warning"},
        )
        assert [d for d in result.diagnostics if d.rule_id == "hooks/matcher-matches-no-tool"] == []

    def test_multiedit_is_a_known_tool(self, tmp_path: Path) -> None:
        result = lint_hooks(
            self._hooks(tmp_path, "PreToolUse", "MultiEdit"),
            {"hooks/matcher-matches-no-tool": "warning"},
        )
        assert [d for d in result.diagnostics if d.rule_id == "hooks/matcher-matches-no-tool"] == []

    def test_mcp_literal_matcher_is_not_dead(self, tmp_path: Path) -> None:
        result = lint_hooks(
            self._hooks(tmp_path, "PreToolUse", "mcp__github__create_issue"),
            {"hooks/matcher-matches-no-tool": "warning"},
        )
        assert [d for d in result.diagnostics if d.rule_id == "hooks/matcher-matches-no-tool"] == []

    def test_case_mismatch_still_flagged_on_tool_event(self, tmp_path: Path) -> None:
        result = lint_hooks(
            self._hooks(tmp_path, "PreToolUse", "bash"),
            {"hooks/matcher-matches-no-tool": "warning"},
        )
        assert (
            len([d for d in result.diagnostics if d.rule_id == "hooks/matcher-matches-no-tool"])
            == 1
        )


class TestToolNameData:
    def test_new_claude_code_tools_are_known(self):
        names = json.loads(
            (
                Path(__file__).resolve().parents[4] / "src/harness_eval/data/tool_names.json"
            ).read_text()
        )
        assert {"TaskCreate", "TaskUpdate", "EnterWorktree", "SendMessage"} <= set(names)
