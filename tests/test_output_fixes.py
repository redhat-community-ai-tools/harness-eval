"""Regression tests for three report-output defects.

- ``harness-lint --format json|sarif --report-card FILE`` printed the
  certification summary on stdout, after the document.
- Scanning ``.`` produced an empty setup name.
- ``harness-autonomy`` never listed the harness checks it skipped on a
  composed-configuration layer.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli
from harness_eval.core.setup import discover_setup

FULLSEND_FIXTURE = Path(__file__).parent / "fixtures" / "sample-fullsend-setup"


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "my-project"
    skill = project / ".claude" / "skills" / "greet"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: greet\ndescription: Use when the user asks for a greeting.\n---\n\nSay hello.\n"
    )
    return project


class TestReportCardWithStructuredOutput:
    @pytest.mark.parametrize("fmt", ["json", "sarif"])
    def test_stdout_is_one_document(self, tmp_path: Path, fmt: str) -> None:
        card = tmp_path / "card.json"
        result = CliRunner().invoke(
            cli,
            ["harness-lint", str(_project(tmp_path)), "--format", fmt, "--report-card", str(card)],
        )
        assert result.exit_code == 0, result.output
        json.loads(result.stdout)
        assert "Certification:" not in result.stdout
        assert "Certification:" in result.stderr
        assert "Report card written to" in result.stderr
        assert "certification" in json.loads(card.read_text())

    def test_terminal_output_keeps_the_summary_on_stdout(self, tmp_path: Path) -> None:
        card = tmp_path / "card.json"
        result = CliRunner().invoke(
            cli, ["harness-lint", str(_project(tmp_path)), "--report-card", str(card)]
        )
        assert result.exit_code == 0, result.output
        assert "Certification:" in result.stdout
        assert "Report card written to" in result.stdout


class TestSetupNameForCurrentDirectory:
    def test_discover_setup_names_the_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project = _project(tmp_path)
        monkeypatch.chdir(project)
        assert discover_setup(Path(".").name, ".").name == "my-project"

    def test_explicit_name_is_kept(self, tmp_path: Path) -> None:
        assert discover_setup("chosen", str(_project(tmp_path))).name == "chosen"

    @pytest.mark.parametrize("command", ["harness-lint", "harness-autonomy", "harness-security"])
    def test_json_report_names_the_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str
    ) -> None:
        monkeypatch.chdir(_project(tmp_path))
        result = CliRunner().invoke(cli, [command, ".", "--format", "json"])
        assert json.loads(result.stdout)["setup"] == "my-project"


class TestAutonomySkippedLayers:
    def _skipped(self, root: Path) -> list[dict[str, str]]:
        result = CliRunner().invoke(cli, ["harness-autonomy", str(root), "--format", "json"])
        skipped: list[dict[str, str]] = json.loads(result.stdout)["coverage"]["skipped"]
        return skipped

    def test_complete_layer_skips_nothing(self, tmp_path: Path) -> None:
        root = tmp_path / "scaffold"
        shutil.copytree(FULLSEND_FIXTURE, root)
        assert self._skipped(root) == []

    def test_org_config_layer_is_listed(self, tmp_path: Path) -> None:
        root = tmp_path / "scaffold"
        shutil.copytree(FULLSEND_FIXTURE, root)
        (root / "config.yaml").write_text("repos: []\n")
        (entry,) = self._skipped(root)
        assert entry["component"] == "harness/triage"
        assert "harness/referenced-file-exists" in entry["rules"]
        assert "composed configuration" in entry["reason"]

    def test_terminal_report_says_what_was_skipped(self, tmp_path: Path) -> None:
        root = tmp_path / "scaffold"
        shutil.copytree(FULLSEND_FIXTURE, root)
        (root / "config.yaml").write_text("repos: []\n")
        result = CliRunner().invoke(cli, ["harness-autonomy", str(root)])
        assert "skipped harness/referenced-file-exists" in result.output
