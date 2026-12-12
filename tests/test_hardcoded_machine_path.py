"""Tests for content/hardcoded-machine-path rule."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from harness_eval.inspection.engine import lint
from harness_eval.inspection.parsers import parse_skill

RULE_CONFIG = {"content/hardcoded-machine-path": "warning"}


def _make_skill(tmp_path: Path, name: str, content: str) -> str:
    skill_dir = tmp_path / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: Test skill\n---\n\n{content}"
    )
    return str(skill_dir)


def _lint_skill(tmp_path: Path, name: str, content: str) -> list[Any]:
    """Create a skill, parse it, and lint with all_skills populated."""
    path = _make_skill(tmp_path, name, content)
    parsed = parse_skill(path)
    scan_state: dict[str, Any] = {}
    result = lint(
        path,
        RULE_CONFIG,
        all_skills=[parsed],
        all_commands=[],
        scan_state=scan_state,
    )
    return [d for d in result.diagnostics if d.rule_id == "content/hardcoded-machine-path"]


class TestHardcodedMachinePath:
    def test_flags_home_path_in_code_block(self, tmp_path: Path) -> None:
        content = "```bash\ncp /home/alice/config.yaml .\n```"
        diags = _lint_skill(tmp_path, "home-path", content)
        assert len(diags) == 1
        assert "/home/alice/" in diags[0].message

    def test_flags_users_path_in_inline_code(self, tmp_path: Path) -> None:
        content = "Run `cat /Users/bob/settings.json` to check config."
        diags = _lint_skill(tmp_path, "users-path", content)
        assert len(diags) == 1
        assert "/Users/bob/" in diags[0].message

    def test_skips_home_in_plain_prose(self, tmp_path: Path) -> None:
        content = "The config is at /home/alice/config.yaml by default."
        diags = _lint_skill(tmp_path, "prose-path", content)
        assert len(diags) == 0

    def test_skips_runner_path(self, tmp_path: Path) -> None:
        content = "```bash\nls /home/runner/work/\n```"
        diags = _lint_skill(tmp_path, "runner-path", content)
        assert len(diags) == 0

    def test_skips_variable_reference(self, tmp_path: Path) -> None:
        content = "```bash\nls /home/$USER/config\n```"
        diags = _lint_skill(tmp_path, "var-path", content)
        assert len(diags) == 0

    def test_flags_windows_path_in_code(self, tmp_path: Path) -> None:
        content = "```\ndir C:\\Users\\Charlie\\Documents\\\n```"
        diags = _lint_skill(tmp_path, "win-path", content)
        assert len(diags) == 1

    def test_skips_path_in_url(self, tmp_path: Path) -> None:
        content = "```\ncurl https://example.com/home/alice/file\n```"
        diags = _lint_skill(tmp_path, "url-path", content)
        assert len(diags) == 0

    def test_reports_the_line_of_the_path(self, tmp_path: Path) -> None:
        content = "Intro.\n\n```bash\necho start\ncp /home/alice/config.yaml .\n```"
        diags = _lint_skill(tmp_path, "line-path", content)
        assert len(diags) == 1
        # 4 frontmatter lines, a blank line, then the body: the path is on line 10.
        skill_md = tmp_path / "line-path" / "SKILL.md"
        assert diags[0].location.file == str(skill_md)
        lines = skill_md.read_text().splitlines()
        assert diags[0].location.start_line is not None
        assert "/home/alice/" in lines[diags[0].location.start_line - 1]

    def test_one_finding_per_path_at_its_first_line(self, tmp_path: Path) -> None:
        content = "```bash\nls /home/alice/a\nls /home/alice/b\nls /Users/bob/c\n```"
        diags = _lint_skill(tmp_path, "dedupe-path", content)
        assert [d.message.split("'")[1] for d in diags] == ["/home/alice/", "/Users/bob/"]
        assert diags[0].location.start_line < diags[1].location.start_line

    @pytest.mark.parametrize(
        "path",
        [
            "/Users/yourname/notes",
            "/Users/your-name/notes",
            "/Users/YourName/notes",
            "/home/you/notes",
            "/home/me/notes",
            "/Users/xxx/notes",
            "/Users/XXXX/notes",
            "/home/example/notes",
            "/home/user/notes",
            "/Users/USERNAME/notes",
            "C:\\Users\\YourName\\notes",
            "C:\\Users\\username\\notes",
        ],
    )
    def test_skips_placeholder_user(self, tmp_path: Path, path: str) -> None:
        diags = _lint_skill(tmp_path, "placeholder-path", f"```\nls {path}\n```")
        assert diags == []

    @pytest.mark.parametrize(
        "path",
        ["/Users/Shared/tools/bin", "C:\\Users\\Public\\Documents\\x", "/home/runner/work/x"],
    )
    def test_skips_account_every_machine_has(self, tmp_path: Path, path: str) -> None:
        diags = _lint_skill(tmp_path, "shared-path", f"```\nls {path}\n```")
        assert diags == []

    @pytest.mark.parametrize("name", ["xavier", "younes", "usera", "maxx", "names"])
    def test_real_names_that_resemble_placeholders_are_flagged(
        self, tmp_path: Path, name: str
    ) -> None:
        diags = _lint_skill(tmp_path, "near-placeholder", f"```\nls /home/{name}/notes\n```")
        assert len(diags) == 1


class TestAttribution:
    """A finding is listed under the component that contains the path."""

    def _setup(self, tmp_path: Path) -> Path:
        skills = tmp_path / ".claude" / "skills"
        _make_skill(skills, "brainstorming", "Nothing machine-specific here.")
        debugging = Path(_make_skill(skills, "systematic-debugging", "See the references."))
        (debugging / "references").mkdir()
        (debugging / "references" / "root-cause-tracing.md").write_text(
            "# Tracing\n\n```bash\ncd /Users/jesse/project\n```\n"
        )
        commands = tmp_path / ".claude" / "commands"
        commands.mkdir(parents=True)
        (commands / "deploy.md").write_text(
            "---\ndescription: Deploy the app\n---\n\nRun `sh /home/dana/deploy.sh`.\n"
        )
        return tmp_path

    def _findings(self, root: Path) -> dict[str, list[Any]]:
        from harness_eval.core.setup import discover_setup
        from harness_eval.inspection.engine import inspect_setup

        results = inspect_setup(discover_setup("t", str(root)), RULE_CONFIG)
        return {
            r.target_name: [d for d in r.diagnostics if d.rule_id.endswith("machine-path")]
            for r in results
        }

    def test_sub_file_path_is_reported_under_its_own_skill(self, tmp_path: Path) -> None:
        found = self._findings(self._setup(tmp_path))
        assert found["brainstorming"] == []
        (finding,) = found["systematic-debugging"]
        assert finding.location.file.endswith(
            str(Path("systematic-debugging") / "references" / "root-cause-tracing.md")
        )
        assert finding.location.start_line == 4

    def test_command_path_is_reported_under_the_command(self, tmp_path: Path) -> None:
        found = self._findings(self._setup(tmp_path))
        (finding,) = found["deploy"]
        assert "/home/dana/" in finding.message
        assert finding.location.start_line == 5

    def test_command_is_checked_without_any_skill(self, tmp_path: Path) -> None:
        commands = tmp_path / ".claude" / "commands"
        commands.mkdir(parents=True)
        (commands / "deploy.md").write_text(
            "---\ndescription: Deploy the app\n---\n\nRun `sh /home/dana/deploy.sh`.\n"
        )
        found = self._findings(tmp_path)
        assert len(found["deploy"]) == 1
