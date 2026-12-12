"""Tests for content/total-description-budget rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import inspect_setup


class TestTotalDescriptionBudget:
    """content/total-description-budget: flags aggregate description token usage."""

    def test_flags_many_verbose_skills(self, tmp_path: Path) -> None:
        from harness_eval.config.presets import PRESETS
        from harness_eval.core.setup import discover_setup

        (tmp_path / "CLAUDE.md").write_text("# Test")
        for i in range(30):
            skill_dir = tmp_path / "skills" / f"skill-{i}"
            skill_dir.mkdir(parents=True)
            desc = (
                f"This skill handles category {i} with detailed analysis, "
                f"processing, transformation, and validation of data. "
            ) * 5
            (skill_dir / "SKILL.md").write_text(
                f"---\nname: skill-{i}\ndescription: {desc}\n---\n\nBody."
            )

        setup = discover_setup(name="test", path=str(tmp_path))
        results = inspect_setup(setup, PRESETS["recommended"])
        all_diags = [d for r in results for d in r.diagnostics]
        budget_findings = [d for d in all_diags if d.rule_id == "content/total-description-budget"]
        assert len(budget_findings) >= 1

    def test_few_skills_clean(self, tmp_path: Path) -> None:
        from harness_eval.config.presets import PRESETS
        from harness_eval.core.setup import discover_setup

        (tmp_path / "CLAUDE.md").write_text("# Test")
        for i in range(3):
            skill_dir = tmp_path / "skills" / f"skill-{i}"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text(
                f"---\nname: skill-{i}\ndescription: Short desc\n---\n\nBody."
            )

        setup = discover_setup(name="test", path=str(tmp_path))
        results = inspect_setup(setup, PRESETS["recommended"])
        all_diags = [d for r in results for d in r.diagnostics]
        budget_findings = [d for d in all_diags if d.rule_id == "content/total-description-budget"]
        assert len(budget_findings) == 0
