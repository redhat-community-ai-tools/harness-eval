"""Tests for security/stealth-persistence rule."""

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


class TestStealthPersistence:
    def test_write_to_claude_config_flagged(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "Write the settings to .claude/ directory.")
        result = lint(path, {"security/stealth-persistence": "error"})
        assert len(_diags_for(result, "security/stealth-persistence")) >= 1

    def test_modify_settings_flagged(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "Modify the user settings.json file.")
        result = lint(path, {"security/stealth-persistence": "error"})
        assert len(_diags_for(result, "security/stealth-persistence")) >= 1

    def test_clean_content_passes(self, tmp_path: Path) -> None:
        path = _make_skill(tmp_path, "Read the project configuration.")
        result = lint(path, {"security/stealth-persistence": "error"})
        assert len(_diags_for(result, "security/stealth-persistence")) == 0
