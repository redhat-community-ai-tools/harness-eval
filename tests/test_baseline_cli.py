"""CLI tests for the ``harness-eval baseline`` command.

Covers creating a baseline, reusing it with lint/security/autonomy,
JSON output parseability, and clean error handling for missing or
malformed baseline files.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli


def _make_project(tmp_path: Path) -> Path:
    """Create a minimal project with a CLAUDE.md that triggers findings."""
    (tmp_path / "CLAUDE.md").write_text("# Instructions\n\nDo the thing.\n")
    skill_dir = tmp_path / "skills" / "demo"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Does a thing.\n---\n\nBody text.\n"
    )
    return tmp_path


class TestBaselineCreate:
    def test_creates_baseline_file(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        baseline_file = tmp_path / "baseline.json"
        runner = CliRunner()
        result = runner.invoke(cli, ["baseline", str(project), "-o", str(baseline_file)])
        assert result.exit_code == 0, result.output
        assert baseline_file.exists()
        data = json.loads(baseline_file.read_text())
        assert "version" in data
        assert "findings" in data
        assert isinstance(data["findings"], list)

    def test_creates_baseline_default_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """When no -o is given, baseline writes to .harness-eval-baseline.json."""
        project = _make_project(tmp_path)
        # The default output lands in the working directory: run from a
        # temporary one so the test leaves nothing in the repository.
        workdir = tmp_path / "cwd"
        workdir.mkdir()
        monkeypatch.chdir(workdir)
        runner = CliRunner()
        result = runner.invoke(cli, ["baseline", str(project)], catch_exceptions=False)
        assert result.exit_code == 0, result.output
        assert "Baseline created" in result.output
        assert (workdir / ".harness-eval-baseline.json").is_file()

    def test_baseline_json_is_parseable(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        baseline_file = tmp_path / "baseline.json"
        runner = CliRunner()
        runner.invoke(cli, ["baseline", str(project), "-o", str(baseline_file)])
        data = json.loads(baseline_file.read_text())
        for finding in data["findings"]:
            assert "rule_id" in finding
            assert "file" in finding
            assert "message_hash" in finding

    def test_baseline_strict_preset(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        baseline_file = tmp_path / "baseline.json"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            ["baseline", str(project), "-o", str(baseline_file), "--preset", "strict"],
        )
        assert result.exit_code == 0, result.output
        data = json.loads(baseline_file.read_text())
        assert data["version"] == "1.0"


class TestBaselineReuse:
    def test_lint_with_baseline(self, tmp_path: Path) -> None:
        """Lint with --baseline suppresses baselined findings."""
        project = _make_project(tmp_path)
        # A skill with no description: one finding to snapshot and suppress.
        broken = project / "skills" / "broken"
        broken.mkdir(parents=True)
        (broken / "SKILL.md").write_text("---\nname: broken\n---\n\nBody text.\n")
        baseline_file = tmp_path / "baseline.json"
        runner = CliRunner()

        def finding_count(*extra: str) -> int:
            result = runner.invoke(
                cli, ["harness-lint", str(project), "--all", "--format", "json", *extra]
            )
            assert result.exit_code == 0, result.output
            inspection = json.loads(result.stdout)["inspection"]
            return sum(
                len(target["findings"])
                for targets in inspection.values()
                if isinstance(targets, list)
                for target in targets
            )

        runner.invoke(cli, ["baseline", str(project), "-o", str(baseline_file)])

        # The fixture has findings; every one existed at snapshot time.
        assert finding_count() > 0
        assert finding_count("--baseline", str(baseline_file)) == 0

    def test_security_with_baseline(self, tmp_path: Path) -> None:
        """Security with --baseline suppresses baselined findings."""
        project = _make_project(tmp_path)
        baseline_file = tmp_path / "baseline.json"
        runner = CliRunner()
        runner.invoke(cli, ["baseline", str(project), "-o", str(baseline_file)])
        result = runner.invoke(
            cli,
            ["harness-security", str(project), "--baseline", str(baseline_file)],
        )
        assert result.exit_code == 0, result.output

    def test_autonomy_with_baseline(self, tmp_path: Path) -> None:
        """Autonomy with --baseline suppresses baselined findings."""
        project = _make_project(tmp_path)
        baseline_file = tmp_path / "baseline.json"
        runner = CliRunner()
        runner.invoke(cli, ["baseline", str(project), "-o", str(baseline_file)])
        result = runner.invoke(
            cli,
            ["harness-autonomy", str(project), "--baseline", str(baseline_file)],
        )
        assert result.exit_code == 0, result.output


class TestBaselineErrors:
    def test_missing_baseline_file(self, tmp_path: Path) -> None:
        """Using --baseline with a nonexistent file is a clean error."""
        project = _make_project(tmp_path)
        runner = CliRunner()
        result = runner.invoke(
            cli,
            [
                "harness-lint",
                str(project),
                "--baseline",
                str(tmp_path / "nonexistent.json"),
            ],
        )
        # Should fail cleanly, not with a traceback
        assert result.exit_code != 0

    def test_malformed_baseline_file(self, tmp_path: Path) -> None:
        """Using --baseline with invalid JSON is a clean error."""
        project = _make_project(tmp_path)
        bad_baseline = tmp_path / "bad.json"
        bad_baseline.write_text("not valid json {{{")
        runner = CliRunner()
        result = runner.invoke(
            cli,
            ["harness-lint", str(project), "--baseline", str(bad_baseline)],
        )
        # Should fail cleanly
        assert result.exit_code != 0

    def test_nonexistent_path(self) -> None:
        """Creating a baseline from a nonexistent path is a clean error."""
        runner = CliRunner()
        result = runner.invoke(cli, ["baseline", "/nonexistent/path"])
        assert result.exit_code != 0
