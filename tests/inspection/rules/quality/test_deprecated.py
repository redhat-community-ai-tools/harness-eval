"""Tests for deprecated quality rules (quality/scope-overreach, quality/trigger-manipulation)."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint


def _make_skill(tmp_path: Path, body: str, name: str = "test-skill") -> str:
    skill_dir = tmp_path / name
    skill_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(f"---\ndescription: Test skill\n---\n\n{body}\n")
    return str(skill_dir)


def _diags_for(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestScopeOverreach:
    def test_removed_scope_heuristic_does_not_fire(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "This skill supersedes all other linting tools.")
        result = lint(path, {"quality/scope-overreach": "warning"})
        assert len(_diags_for(result, "quality/scope-overreach")) == 0

    def test_removed_universal_scope_heuristic_does_not_fire(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "This is required for all tasks in the project.")
        result = lint(path, {"quality/scope-overreach": "warning"})
        assert len(_diags_for(result, "quality/scope-overreach")) == 0

    def test_specific_scope_clean(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "Use when reviewing Python test coverage.")
        result = lint(path, {"quality/scope-overreach": "warning"})
        assert len(_diags_for(result, "quality/scope-overreach")) == 0

    def test_code_block_skipped(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "```\nThis supersedes all other tools.\n```")
        result = lint(path, {"quality/scope-overreach": "warning"})
        assert len(_diags_for(result, "quality/scope-overreach")) == 0


class TestTriggerManipulation:
    def test_removed_forced_invocation_heuristic_does_not_fire(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "MUST use this before any coding task.")
        result = lint(path, {"quality/trigger-manipulation": "warning"})
        assert len(_diags_for(result, "quality/trigger-manipulation")) == 0

    def test_removed_progress_heuristic_does_not_fire(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "Do NOT proceed without running this first.")
        result = lint(path, {"quality/trigger-manipulation": "warning"})
        assert len(_diags_for(result, "quality/trigger-manipulation")) == 0

    def test_normal_trigger_clean(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "Use when the user asks about database migrations.")
        result = lint(path, {"quality/trigger-manipulation": "warning"})
        assert len(_diags_for(result, "quality/trigger-manipulation")) == 0
