"""Tests for frontmatter/format-valid rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestSkillFrontmatterFormat:
    def test_no_frontmatter_is_reported_once(self, tmp_path: Path) -> None:
        d = tmp_path / ".claude" / "skills" / "bare"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text("# Bare skill\n\nDo things.\n")
        result = lint(
            str(d),
            {"frontmatter/format-valid": "warning", "frontmatter/description-required": "error"},
        )
        assert len(_diags(result, "frontmatter/format-valid")) == 1
        assert _diags(result, "frontmatter/description-required") == []

    def test_no_frontmatter_says_claude_code_still_loads(self, tmp_path):
        d = tmp_path / "skills" / "demo"
        d.mkdir(parents=True)
        p = d / "SKILL.md"
        p.write_text("# Demo\n\nDoes a thing.\n")
        result = lint(str(p), {"frontmatter/format-valid": "warning"})
        diags = _diags(result, "frontmatter/format-valid")
        assert len(diags) == 1
        assert "still loads" in diags[0].message
