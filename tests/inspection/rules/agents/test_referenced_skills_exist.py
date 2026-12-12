"""Tests for agent/referenced-skills-exist rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.core.setup import discover_setup
from harness_eval.inspection.engine import inspect_setup, lint_agent


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestAgentSkillReferences:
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

    def test_agent_namespaced_and_external_references(self, tmp_path: Path) -> None:
        self._repo(tmp_path)
        agent = tmp_path / ".claude" / "agents" / "a.md"
        agent.parent.mkdir(parents=True)
        agent.write_text(
            "---\ndescription: d\nskills: [mine:foo, superpowers:debugging, ghost]\n---\nbody\n"
        )
        result = lint_agent(
            str(agent),
            {"agent/referenced-skills-exist": "error"},
            scan_state={"project_root": str(tmp_path)},
        )
        diags = _diags(result, "agent/referenced-skills-exist")
        assert [d.message for d in diags] == [
            "Agent references skill 'ghost' but no SKILL.md found for it"
        ]

    def test_path_style_skill_reference(self, tmp_path: Path) -> None:
        (tmp_path / "skills" / "presentation" / "structure").mkdir(parents=True)
        (tmp_path / "skills" / "presentation" / "structure" / "SKILL.md").write_text(
            "---\nname: s\ndescription: d\n---\n"
        )
        agent = tmp_path / ".claude" / "agents" / "a.md"
        agent.parent.mkdir(parents=True)
        agent.write_text("---\ndescription: d\nskills: [presentation/structure]\n---\nbody\n")
        result = lint_agent(
            str(agent),
            {"agent/referenced-skills-exist": "error"},
            scan_state={"project_root": str(tmp_path)},
        )
        assert _diags(result, "agent/referenced-skills-exist") == []

    def test_skill_reference_resolves_by_frontmatter_name(self, tmp_path):
        s = tmp_path / "skills" / "environments"
        s.mkdir(parents=True)
        (s / "SKILL.md").write_text(
            "---\nname: domino-environments\ndescription: envs\n---\nbody\n"
        )
        a = tmp_path / ".claude" / "agents"
        a.mkdir(parents=True)
        p = a / "setup.md"
        p.write_text(
            "---\nname: setup\ndescription: sets up\nskills:\n  - domino-environments\n"
            "  - environments\n  - nowhere\n---\nbody\n"
        )
        setup = discover_setup("t", str(tmp_path))
        msgs = [
            d.message
            for r in inspect_setup(setup, {"agent/referenced-skills-exist": "error"})
            for d in _diags(r, "agent/referenced-skills-exist")
        ]
        assert len(msgs) == 1 and "nowhere" in msgs[0]

    def test_skills_in_a_submodule_are_not_missing(self, tmp_path):
        (tmp_path / ".gitmodules").write_text(
            '[submodule ".claude/skills"]\n\tpath = .claude/skills\n\turl = x\n'
        )
        a = tmp_path / ".claude" / "agents"
        a.mkdir(parents=True)
        (a / "gov.md").write_text("---\nname: gov\ndescription: g\nskills: governance\n---\nbody\n")
        setup = discover_setup("t", str(tmp_path))
        assert [
            d
            for r in inspect_setup(setup, {"agent/referenced-skills-exist": "error"})
            for d in _diags(r, "agent/referenced-skills-exist")
        ] == []
