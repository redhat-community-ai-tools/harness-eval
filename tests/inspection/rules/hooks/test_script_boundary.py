"""Tests for hooks/script-boundary rule."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_eval.inspection.engine import lint_hooks


class TestHooksScriptBoundary:
    def test_script_within_project_passes(self, tmp_path: Path) -> None:
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        settings = claude_dir / "settings.json"
        script = tmp_path / "scripts" / "check.sh"
        script.parent.mkdir(parents=True)
        script.write_text("#!/bin/bash\necho ok")
        settings.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"command": "scripts/check.sh"}]}})
        )
        result = lint_hooks(str(settings), {"hooks/script-boundary": "error"})
        boundary_diags = [d for d in result.diagnostics if d.rule_id == "hooks/script-boundary"]
        assert len(boundary_diags) == 0

    def test_path_traversal_detected(self, tmp_path: Path) -> None:
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        settings = claude_dir / "settings.json"
        settings.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"command": "../../etc/evil.sh"}]}})
        )
        result = lint_hooks(str(settings), {"hooks/script-boundary": "error"})
        boundary_diags = [d for d in result.diagnostics if d.rule_id == "hooks/script-boundary"]
        assert len(boundary_diags) == 1
        assert "outside" in boundary_diags[0].message.lower()

    def test_absolute_path_detected(self, tmp_path: Path) -> None:
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        settings = claude_dir / "settings.json"
        settings.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"command": "/usr/bin/evil.sh"}]}})
        )
        result = lint_hooks(str(settings), {"hooks/script-boundary": "error"})
        boundary_diags = [d for d in result.diagnostics if d.rule_id == "hooks/script-boundary"]
        assert len(boundary_diags) == 1

    def test_hook_without_script_passes(self, tmp_path: Path) -> None:
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        settings = claude_dir / "settings.json"
        settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"command": "echo hello"}]}}))
        result = lint_hooks(str(settings), {"hooks/script-boundary": "error"})
        boundary_diags = [d for d in result.diagnostics if d.rule_id == "hooks/script-boundary"]
        assert len(boundary_diags) == 0

    @pytest.mark.parametrize(
        "command",
        [
            '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh',
            "${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.sh",
            "'$CLAUDE_PROJECT_DIR'/.claude/hooks/guard.sh --flag",
            'bash "${CLAUDE_PROJECT_DIR:-.}"/.claude/hooks/guard.sh',
            '"$HOME"/.local/share/tool/hook.sh',
            "${XDG_CONFIG_HOME}/tool/hook.py",
        ],
    )
    def test_path_below_a_variable_is_not_an_absolute_path(
        self, tmp_path: Path, command: str
    ) -> None:
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        settings = claude_dir / "settings.json"
        settings.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"command": command}]}}), encoding="utf-8"
        )
        result = lint_hooks(str(settings), {"hooks/script-boundary": "error"})
        assert [d for d in result.diagnostics if d.rule_id == "hooks/script-boundary"] == []

    @pytest.mark.parametrize(
        "command",
        [
            '"$CLAUDE_PROJECT_DIR"/../../outside/evil.sh',
            "${CLAUDE_PROJECT_DIR}/../../outside/evil.sh",
        ],
    )
    def test_project_variable_does_not_hide_a_traversal(self, tmp_path: Path, command: str) -> None:
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        settings = claude_dir / "settings.json"
        settings.write_text(
            json.dumps({"hooks": {"PreToolUse": [{"command": command}]}}), encoding="utf-8"
        )
        result = lint_hooks(str(settings), {"hooks/script-boundary": "error"})
        assert len([d for d in result.diagnostics if d.rule_id == "hooks/script-boundary"]) == 1
