"""Tests for content/circular-references rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint
from harness_eval.inspection.parsers import parse_skill


def _make_skill(tmp_path: Path, name: str, body: str) -> str:
    skill_dir = tmp_path / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Test skill for {name}\n---\n\n{body}"
    )
    return str(skill_dir)


def _rule_ids(result: object) -> set[str]:
    return {d.rule_id for d in result.diagnostics}


class TestCircularReferences:
    def test_detects_simple_cycle(self, tmp_path: Path) -> None:
        _make_skill(tmp_path, "skill-a", "This skill invokes /skill-b to complete its work.")
        path_b = _make_skill(tmp_path, "skill-b", "This skill calls /skill-a for processing.")

        all_skills = [
            parse_skill(str(tmp_path / "skill-a")),
            parse_skill(str(tmp_path / "skill-b")),
        ]
        result = lint(path_b, all_skills=all_skills, all_commands=[])
        ids = _rule_ids(result)
        assert "content/circular-references" in ids

    def test_no_cycle_is_clean(self, tmp_path: Path) -> None:
        _make_skill(tmp_path, "skill-a", "This skill invokes /skill-b to complete its work.")
        path_b = _make_skill(tmp_path, "skill-b", "This skill does its own thing independently.")

        all_skills = [
            parse_skill(str(tmp_path / "skill-a")),
            parse_skill(str(tmp_path / "skill-b")),
        ]
        result = lint(path_b, all_skills=all_skills, all_commands=[])
        ids = _rule_ids(result)
        assert "content/circular-references" not in ids

    def test_detects_three_node_cycle(self, tmp_path: Path) -> None:
        _make_skill(tmp_path, "alpha", "This skill triggers /beta for next step.")
        _make_skill(tmp_path, "beta", "This skill runs /gamma to finalize.")
        path_c = _make_skill(tmp_path, "gamma", "This skill calls /alpha to restart.")

        all_skills = [
            parse_skill(str(tmp_path / "alpha")),
            parse_skill(str(tmp_path / "beta")),
            parse_skill(str(tmp_path / "gamma")),
        ]
        result = lint(path_c, all_skills=all_skills, all_commands=[])
        ids = _rule_ids(result)
        assert "content/circular-references" in ids
