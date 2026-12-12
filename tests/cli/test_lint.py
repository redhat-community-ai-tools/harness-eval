"""Tests for CLI lint command."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from harness_eval.cli import cli


class TestLintOutputFlag:
    """Bug #4: --output was silently ignored for terminal format."""

    def test_terminal_output_written_to_file(self, tmp_path: Path) -> None:
        runner = CliRunner()
        project = tmp_path / "project"
        project.mkdir()
        output_file = tmp_path / "report.txt"
        (project / "CLAUDE.md").write_text("# Test project\n\nUse /alpha for stuff.")
        skill_dir = project / "skills" / "alpha"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: alpha\ndescription: Test skill\n---\n\nDo stuff."
        )
        result = runner.invoke(
            cli,
            ["harness-lint", str(project), "--format", "terminal", "--output", str(output_file)],
        )
        assert result.exit_code == 0
        assert output_file.exists()
        content = output_file.read_text(encoding="utf-8")
        assert len(content) > 0

    def test_json_output_still_works(self, tmp_path: Path) -> None:
        import json

        runner = CliRunner()
        project = tmp_path / "project"
        project.mkdir()
        output_file = tmp_path / "report.json"
        (project / "CLAUDE.md").write_text("# Test project")
        skill_dir = project / "skills" / "alpha"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: alpha\ndescription: Test skill\n---\n\nDo stuff."
        )
        result = runner.invoke(
            cli,
            ["harness-lint", str(project), "--format", "json", "--output", str(output_file)],
        )
        assert result.exit_code == 0
        assert output_file.exists()
        data = json.loads(output_file.read_text())
        assert "inspection" in data

    def test_single_file_terminal_output_written_to_file(self, tmp_path: Path) -> None:
        runner = CliRunner()
        project = tmp_path / "project"
        project.mkdir()
        output_file = tmp_path / "report.txt"
        skill_dir = project / "skills" / "alpha"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text("---\nname: alpha\ndescription: Test skill\n---\n\nDo stuff.")
        result = runner.invoke(
            cli,
            [
                "harness-lint",
                str(skill_md),
                "--format",
                "terminal",
                "--output",
                str(output_file),
            ],
        )
        assert result.exit_code == 0
        assert output_file.exists()
        content = output_file.read_text(encoding="utf-8")
        assert len(content) > 0


def _three_defect_setup(tmp_path: Path) -> Path:
    """A shadowed allow entry, a missing slash command and two unread skill
    keys in one setup, next to an existing /deploy skill."""
    import json

    root = tmp_path / "repo"
    skill = root / ".claude" / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: deploy\ndescription: Deploy the service to staging.\n"
        "tools: Bash\nlicence: MIT\n---\n\n# Deploy\n\nDeploy the service.\n"
    )
    (root / ".claude" / "settings.json").write_text(
        json.dumps({"permissions": {"allow": ["Bash(git status)"], "ask": ["Bash(git status)"]}})
    )
    (root / "CLAUDE.md").write_text(
        "# Project\n\nBefore committing, run /lint-all.\nAlways invoke /deploy for deployments.\n"
    )
    return root


class TestLintStructuredOutputAcrossComponentTypes:
    """Hooks, context-file and frontmatter findings stay one parseable document."""

    ASK_SHADOWED = "hooks/permission-ask-shadowed"
    MISSING_COMMAND = "claude-md/references-nonexistent-command"
    UNKNOWN_KEY = "frontmatter/unknown-key"

    @staticmethod
    def _findings(data: dict) -> list[dict]:
        return [
            f
            for kind, components in data["inspection"].items()
            if kind != "summary"
            for component in components
            for f in component.get("findings", [])
        ]

    def test_all_json_is_one_document_with_the_three_rules(self, tmp_path: Path) -> None:
        import json

        root = _three_defect_setup(tmp_path)
        result = CliRunner().invoke(cli, ["harness-lint", str(root), "--all", "--format", "json"])
        data = json.loads(result.output)
        by_rule: dict[str, list[dict]] = {}
        for f in self._findings(data):
            by_rule.setdefault(f["rule"], []).append(f)
        assert len(by_rule[self.ASK_SHADOWED]) == 1
        assert len(by_rule[self.MISSING_COMMAND]) == 1
        assert len(by_rule[self.UNKNOWN_KEY]) == 2
        assert by_rule[self.MISSING_COMMAND][0]["data"] == {"name": "lint-all", "line": 3}
        assert by_rule[self.ASK_SHADOWED][0]["rule_effect"] == "block"
        assert by_rule[self.UNKNOWN_KEY][0]["rule_effect"] == "advice"

    def test_default_lint_runs_only_the_two_advice_rules(self, tmp_path: Path) -> None:
        import json

        root = _three_defect_setup(tmp_path)
        result = CliRunner().invoke(cli, ["harness-lint", str(root), "--format", "json"])
        rules = {f["rule"] for f in self._findings(json.loads(result.output))}
        assert self.MISSING_COMMAND in rules
        assert self.UNKNOWN_KEY in rules
        assert self.ASK_SHADOWED not in rules

    def test_sarif_is_one_document(self, tmp_path: Path) -> None:
        import json

        root = _three_defect_setup(tmp_path)
        result = CliRunner().invoke(cli, ["harness-lint", str(root), "--all", "--format", "sarif"])
        data = json.loads(result.output)
        rule_ids = {r["ruleId"] for r in data["runs"][0]["results"]}
        assert {self.ASK_SHADOWED, self.MISSING_COMMAND, self.UNKNOWN_KEY} <= rule_ids
