"""Tests for hooks/script-boundary rule."""

from __future__ import annotations

import json
from pathlib import Path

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
