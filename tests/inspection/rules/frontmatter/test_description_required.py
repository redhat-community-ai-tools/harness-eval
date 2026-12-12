"""Tests for frontmatter/description-required rule."""

from __future__ import annotations

from harness_eval.inspection.engine import lint


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestDescriptionRequired:
    def test_missing_skill_description_is_a_warning_with_fallback_wording(self, tmp_path):
        d = tmp_path / "skills" / "demo"
        d.mkdir(parents=True)
        p = d / "SKILL.md"
        p.write_text("---\nname: demo\n---\nDoes a thing.\n")
        result = lint(str(p), {"frontmatter/description-required": "warning"})
        diags = _diags(result, "frontmatter/description-required")
        assert len(diags) == 1
        assert "first paragraph" in diags[0].message
        assert "specification requires" in diags[0].message
