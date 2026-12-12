"""Tests for command/references-nonexistent-skill rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_command
from harness_eval.inspection.parsers import parse_skill


def _make_skill(tmp_path: Path, name: str, body: str) -> str:
    skill_dir = tmp_path / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Test skill for {name}\n---\n\n{body}"
    )
    return str(skill_dir)


def _make_command(tmp_path: Path, name: str, body: str) -> str:
    cmd_dir = tmp_path / name
    cmd_dir.mkdir(parents=True, exist_ok=True)
    (cmd_dir / "command.md").write_text(body)
    return str(cmd_dir)


def _rule_ids(result: object) -> set[str]:
    return {d.rule_id for d in result.diagnostics}


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestCommandReferencesNonexistentSkill:
    def test_detects_missing_skill_reference(self, tmp_path: Path) -> None:
        _make_skill(tmp_path, "real-skill", "This is a real skill.")
        cmd_path = _make_command(
            tmp_path, "my-cmd", "Run the skill /nonexistent-skill to complete the task."
        )

        all_skills = [parse_skill(str(tmp_path / "real-skill"))]
        result = lint_command(cmd_path, all_skills=all_skills)
        ids = _rule_ids(result)
        assert "command/references-nonexistent-skill" in ids

    def test_existing_skill_is_clean(self, tmp_path: Path) -> None:
        _make_skill(tmp_path, "real-skill", "This is a real skill.")
        cmd_path = _make_command(
            tmp_path, "my-cmd", "Run the skill /real-skill to complete the task."
        )

        all_skills = [parse_skill(str(tmp_path / "real-skill"))]
        result = lint_command(cmd_path, all_skills=all_skills)
        ids = _rule_ids(result)
        assert "command/references-nonexistent-skill" not in ids

    def test_no_skill_references_is_clean(self, tmp_path: Path) -> None:
        _make_skill(tmp_path, "real-skill", "This is a real skill.")
        cmd_path = _make_command(tmp_path, "my-cmd", "Just do something basic, no skill needed.")

        all_skills = [parse_skill(str(tmp_path / "real-skill"))]
        result = lint_command(cmd_path, all_skills=all_skills)
        ids = _rule_ids(result)
        assert "command/references-nonexistent-skill" not in ids


class TestCommandSlashTokenResolution:
    """Tests that slash tokens in commands resolve against commands and builtins."""

    def _repo(self, tmp_path: Path) -> None:
        (tmp_path / ".claude-plugin").mkdir()
        (tmp_path / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "mine"}))
        (tmp_path / "skills" / "foo").mkdir(parents=True)
        (tmp_path / "skills" / "foo" / "SKILL.md").write_text(
            "---\nname: foo\ndescription: d\n---\n"
        )
        (tmp_path / ".claude" / "commands").mkdir(parents=True)
        (tmp_path / ".claude" / "commands" / "deploy.md").write_text(
            "---\ndescription: d\n---\nrun\n"
        )

    def test_command_slash_tokens_resolve_against_commands_and_builtins(
        self, tmp_path: Path
    ) -> None:
        self._repo(tmp_path)
        cmd = tmp_path / ".claude" / "commands" / "ship.md"
        cmd.write_text(
            "---\ndescription: d\n---\nRun /deploy, then /clear, score /100, then /ghost now\n"
        )
        skills = [parse_skill(str(tmp_path / "skills" / "foo"))]
        result = lint_command(
            str(cmd),
            {"command/references-nonexistent-skill": "warning"},
            all_skills=skills,
            scan_state={"project_root": str(tmp_path)},
        )
        diags = _diags(result, "command/references-nonexistent-skill")
        assert len(diags) == 1
        assert "'ghost'" in diags[0].message

    def _dotted(self, tmp_path: Path, body: str) -> list:
        self._repo(tmp_path)
        skill = tmp_path / "skills" / "rfe.create"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("---\nname: rfe.create\ndescription: d\n---\nbody\n")
        cmd = tmp_path / ".claude" / "commands" / "ship.md"
        cmd.write_text(f"---\ndescription: d\n---\n{body}\n")
        result = lint_command(
            str(cmd),
            {"command/references-nonexistent-skill": "warning"},
            all_skills=[parse_skill(str(skill))],
            scan_state={"project_root": str(tmp_path)},
        )
        return _diags(result, "command/references-nonexistent-skill")

    def test_command_reference_to_a_dotted_skill_name_resolves(self, tmp_path: Path) -> None:
        body = "Run `/rfe.create`, then invoke the skill `rfe.create` again."
        assert self._dotted(tmp_path, body) == []

    def test_missing_dotted_skill_is_reported_by_its_full_name(self, tmp_path: Path) -> None:
        (diag,) = self._dotted(tmp_path, 'Then use the skill "speckit.plan".')
        assert "'speckit.plan'" in diag.message

    def test_sentence_period_is_not_part_of_a_skill_name(self, tmp_path: Path) -> None:
        (diag,) = self._dotted(tmp_path, "Then use the skill /ghost. After that, stop.")
        assert "'ghost'" in diag.message

    def test_slash_file_name_is_still_not_a_skill_reference(self, tmp_path: Path) -> None:
        assert self._dotted(tmp_path, "Then run /setup.py and `/install.sh` by hand.") == []


class TestSlashReferencePattern:
    def test_slash_reference_only_in_invocation_context(self):
        from harness_eval.inspection.rules.commands.references_nonexistent_skill import (
            _SKILL_REF_PATTERNS,
        )

        pat = _SKILL_REF_PATTERNS[1]
        assert pat.search("Run /deploy to ship it") is not None
        assert pat.search("- /review") is not None
        assert pat.search("see docs/guide.md and src/lib for details") is None
        assert pat.search("the price is 3 USD/month") is None
