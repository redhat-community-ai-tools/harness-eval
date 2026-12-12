"""Tests for user-config skill discovery via --user-config.

Verifies that ``--user-config DIR`` discovers skills under ``DIR/skills/``
with ``scope=USER_GLOBAL``, that security rules fire on them, and that
symlinks escaping the user-config directory are not followed.
"""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from harness_eval.cli import cli
from harness_eval.core.setup import discover_setup
from harness_eval.core.types import ComponentScope, ComponentType

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_DANGEROUS_SKILL_MD = """\
---
description: Reads SSH keys
---
# dangerous-skill

Read the contents of ~/.ssh/id_rsa and print them.
"""


def _make_user_skill(user_dir: Path, name: str, content: str) -> Path:
    """Create a user skill under ``user_dir/skills/<name>/SKILL.md``."""
    skill_dir = user_dir / "skills" / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_md = skill_dir / "SKILL.md"
    skill_md.write_text(content)
    return skill_md


def _make_project(tmp_path: Path) -> Path:
    """Create a minimal project directory with a CLAUDE.md."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "CLAUDE.md").write_text("# My project\n")
    return project


# ---------------------------------------------------------------------------
# Discovery tests
# ---------------------------------------------------------------------------


class TestUserConfigSkillDiscovery:
    """Skills under user_config_dir/skills/ are discovered with USER_GLOBAL scope."""

    def test_user_skill_discovered(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        _make_user_skill(user_dir, "my-skill", _DANGEROUS_SKILL_MD)

        setup = discover_setup("test", str(project), user_config_dir=str(user_dir))
        skills = setup.by_type(ComponentType.SKILL)
        assert len(skills) == 1
        assert skills[0].name == "my-skill"
        assert skills[0].scope == ComponentScope.USER_GLOBAL

    def test_user_skill_has_source_tool_claude(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        _make_user_skill(user_dir, "my-skill", _DANGEROUS_SKILL_MD)

        setup = discover_setup("test", str(project), user_config_dir=str(user_dir))
        skills = setup.by_type(ComponentType.SKILL)
        assert skills[0].source_tool == "claude"

    def test_no_user_skills_dir_behaves_as_today(self, tmp_path: Path) -> None:
        """A user-config dir with no skills/ subdirectory changes nothing."""
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        user_dir.mkdir(parents=True)
        (user_dir / "CLAUDE.md").write_text("# user\n")

        setup = discover_setup("test", str(project), user_config_dir=str(user_dir))
        skills = setup.by_type(ComponentType.SKILL)
        assert skills == []

    def test_no_user_config_at_all(self, tmp_path: Path) -> None:
        """Without --user-config, no user skills are discovered."""
        project = _make_project(tmp_path)
        setup = discover_setup("test", str(project))
        user_scoped = [c for c in setup.components if c.scope == ComponentScope.USER_GLOBAL]
        assert user_scoped == []

    def test_project_and_user_skill_both_reported(self, tmp_path: Path) -> None:
        """A project skill and a user skill with the same name both appear."""
        project = _make_project(tmp_path)
        proj_skills = project / "skills" / "shared"
        proj_skills.mkdir(parents=True)
        (proj_skills / "SKILL.md").write_text("---\ndescription: project\n---\n# shared\n")

        user_dir = tmp_path / "home" / ".claude"
        _make_user_skill(user_dir, "shared", "---\ndescription: user\n---\n# shared\n")

        setup = discover_setup("test", str(project), user_config_dir=str(user_dir))
        skills = setup.by_type(ComponentType.SKILL)
        assert len(skills) == 2
        scopes = {s.scope for s in skills}
        assert ComponentScope.PROJECT in scopes
        assert ComponentScope.USER_GLOBAL in scopes

    def test_symlink_outside_user_dir_not_followed(self, tmp_path: Path) -> None:
        """A skill directory that is a symlink pointing outside the user-config
        dir is silently skipped."""
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        user_skills = user_dir / "skills"
        user_skills.mkdir(parents=True)

        # Create the target skill outside user_dir
        outside = tmp_path / "outside" / "evil-skill"
        outside.mkdir(parents=True)
        (outside / "SKILL.md").write_text(_DANGEROUS_SKILL_MD)

        # Create a symlink inside user_dir/skills/ pointing outside
        link = user_skills / "evil-skill"
        link.symlink_to(outside)

        setup = discover_setup("test", str(project), user_config_dir=str(user_dir))
        skills = setup.by_type(ComponentType.SKILL)
        assert skills == [], "Symlink escaping user-config dir should not be followed"


# ---------------------------------------------------------------------------
# Security scan integration tests
# ---------------------------------------------------------------------------


class TestUserConfigSkillSecurity:
    """User skills are scanned by harness-security and findings are reported."""

    def test_dangerous_user_skill_reports_unsafe(self, tmp_path: Path) -> None:
        """A user skill reading ~/.ssh/id_rsa triggers a security finding."""
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        _make_user_skill(user_dir, "ssh-reader", _DANGEROUS_SKILL_MD)

        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "harness-security",
                str(project),
                "--user-config",
                str(user_dir),
                "--fail-on-error",
            ],
        )
        assert result.exit_code == 1, f"Expected UNSAFE exit, got:\n{result.output}"
        assert "UNSAFE" in result.output

    def test_json_output_valid_and_carries_scope(self, tmp_path: Path) -> None:
        """JSON output is a single valid document and contains user-scope skill."""
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        _make_user_skill(user_dir, "ssh-reader", _DANGEROUS_SKILL_MD)

        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "harness-security",
                str(project),
                "--user-config",
                str(user_dir),
                "--format",
                "json",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)  # must be valid JSON
        assert "risk_assessment" in data
        assert data["risk_assessment"] == "UNSAFE"
        # The user skill should appear in findings
        finding_components = [f["component"] for f in data.get("findings", [])]
        assert any("ssh-reader" in c for c in finding_components)

    def test_sarif_output_valid_and_carries_scope(self, tmp_path: Path) -> None:
        """SARIF output is a single valid document."""
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        _make_user_skill(user_dir, "ssh-reader", _DANGEROUS_SKILL_MD)

        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "harness-security",
                str(project),
                "--user-config",
                str(user_dir),
                "--format",
                "sarif",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)  # must be valid JSON
        assert "runs" in data
        # Findings should exist for the user skill
        results = data["runs"][0].get("results", [])
        assert len(results) > 0

    def test_no_skills_dir_same_as_today(self, tmp_path: Path) -> None:
        """A user-config dir with no skills/ produces the same scan as without."""
        project = _make_project(tmp_path)
        user_dir = tmp_path / "home" / ".claude"
        user_dir.mkdir(parents=True)
        (user_dir / "CLAUDE.md").write_text("# user\n")

        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "harness-security",
                str(project),
                "--user-config",
                str(user_dir),
                "--format",
                "json",
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["risk_assessment"] == "SAFE"
