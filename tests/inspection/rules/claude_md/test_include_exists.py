"""Tests for claude-md/include-exists rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint_claude_md


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestIncludeExists:
    def test_cursor_rule_imports_resolve_from_project_root(self, tmp_path: Path) -> None:
        (tmp_path / ".git").mkdir()  # anchor the project root inside tmp_path
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "guide.md").write_text("# guide\n")
        rules = tmp_path / ".cursor" / "rules"
        rules.mkdir(parents=True)
        (rules / "main.mdc").write_text(
            "---\nalwaysApply: true\n---\nSee @docs/guide.md and @docs/missing.md\n"
        )
        result = lint_claude_md(str(rules / "main.mdc"), {"claude-md/include-exists": "error"})
        diags = _diags(result, "claude-md/include-exists")
        assert len(diags) == 1
        assert "missing.md" in diags[0].message

    def test_conditional_import_is_not_broken(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text(
            "First, check @AGENTS.override.md if exists.\nThen @missing.md\n"
        )
        result = lint_claude_md(str(tmp_path / "CLAUDE.md"), {"claude-md/include-exists": "error"})
        diags = _diags(result, "claude-md/include-exists")
        assert len(diags) == 1 and "missing.md" in diags[0].message
