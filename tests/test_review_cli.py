"""CLI tests for the ``harness-eval harness-review`` command.

Covers terminal and JSON output paths, provider/model option handling,
and the missing-API-key error — all with a stubbed LLM client so no
network or API keys are needed.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from harness_eval.cli import cli


def _make_project(tmp_path: Path) -> Path:
    """Create a minimal project with a reviewable component."""
    (tmp_path / "CLAUDE.md").write_text("# Instructions\n\nDo the thing.\n")
    skill_dir = tmp_path / "skills" / "demo"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Does a thing.\n---\n\nBody text.\n"
    )
    return tmp_path


def _stub_llm_response() -> str:
    """Return a canned LLM response in JSON format."""
    return json.dumps(
        {
            "issues": [
                {
                    "category": "specificity",
                    "description": "Vague instructions",
                    "severity": "warning",
                    "evidence": "The body text is too generic.",
                    "suggestion": "Add specific examples.",
                }
            ],
            "verdict": "REVIEW",
            "summary": "Some vague instructions found.",
        }
    )


class _FakeLLMClient:
    """A stub LLM client that returns a canned response without network."""

    def __init__(self, model: str = "fake-model") -> None:
        self.model = model
        self.calls_total = 0
        self.calls_succeeded = 0

    def _ensure_client(self) -> None:
        # No API key needed
        pass

    def generate(self, system: str, prompt: str) -> str:
        self.calls_total += 1
        self.calls_succeeded += 1
        return _stub_llm_response()


class TestReviewTerminalOutput:
    def test_review_terminal_format(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ):
            result = runner.invoke(
                cli,
                ["harness-review", str(project), "--format", "terminal"],
            )
        assert result.exit_code == 0, result.output
        assert "Review" in result.output or "review" in result.output.lower()

    def test_review_terminal_shows_issues(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ):
            result = runner.invoke(
                cli,
                ["harness-review", str(project)],
            )
        assert result.exit_code == 0, result.output
        # Should show the component name, verdict info, and issue count
        assert "components reviewed" in result.output.lower() or "reviewed" in result.output.lower()

    def test_review_terminal_no_issues(self, tmp_path: Path) -> None:
        """When the LLM finds no issues, the terminal output still works."""
        project = _make_project(tmp_path)
        runner = CliRunner()

        clean_client = _FakeLLMClient()

        def _no_issues(system: str, prompt: str) -> str:
            clean_client.calls_total += 1
            clean_client.calls_succeeded += 1
            return json.dumps({"issues": [], "verdict": "KEEP", "summary": "All good."})

        clean_client.generate = _no_issues  # type: ignore[assignment]
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=clean_client,
        ):
            result = runner.invoke(cli, ["harness-review", str(project)])
        assert result.exit_code == 0, result.output
        assert "no issues" in result.output.lower() or "0 rubric issues" in result.output.lower()


class TestReviewJsonOutput:
    def test_review_json_format(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ):
            result = runner.invoke(
                cli,
                ["harness-review", str(project), "--format", "json"],
            )
        assert result.exit_code == 0, result.output
        data = json.loads(result.stdout)
        assert "setup" in data
        assert "component_count" in data
        assert "rubric" in data
        assert isinstance(data["rubric"], list)
        assert "metadata" in data

    def test_review_json_is_parseable(self, tmp_path: Path) -> None:
        """JSON output must be a single parseable document."""
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ):
            result = runner.invoke(
                cli,
                ["harness-review", str(project), "--format", "json"],
            )
        # Must parse as valid JSON — no extra text before or after
        data = json.loads(result.stdout)
        assert "unreviewed" in data


class TestReviewProviderModelOptions:
    def test_default_provider_gemini(self, tmp_path: Path) -> None:
        """Default provider is gemini."""
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ) as mock_create:
            result = runner.invoke(cli, ["harness-review", str(project)])
        assert result.exit_code == 0, result.output
        mock_create.assert_called_once_with("gemini", None, base_url=None)

    def test_provider_anthropic(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ) as mock_create:
            result = runner.invoke(
                cli,
                ["harness-review", str(project), "--provider", "anthropic"],
            )
        assert result.exit_code == 0, result.output
        mock_create.assert_called_once_with("anthropic", None, base_url=None)

    def test_provider_openai_with_model(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ) as mock_create:
            result = runner.invoke(
                cli,
                [
                    "harness-review",
                    str(project),
                    "--provider",
                    "openai",
                    "--model",
                    "gpt-4o",
                ],
            )
        assert result.exit_code == 0, result.output
        mock_create.assert_called_once_with("openai", "gpt-4o", base_url=None)

    def test_provider_openai_with_base_url(self, tmp_path: Path) -> None:
        project = _make_project(tmp_path)
        runner = CliRunner()
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=_FakeLLMClient(),
        ) as mock_create:
            result = runner.invoke(
                cli,
                [
                    "harness-review",
                    str(project),
                    "--provider",
                    "openai",
                    "--base-url",
                    "https://my-gateway.example/v1",
                ],
            )
        assert result.exit_code == 0, result.output
        mock_create.assert_called_once_with(
            "openai", None, base_url="https://my-gateway.example/v1"
        )


class TestReviewMissingKeyError:
    def test_missing_api_key_gemini(self, tmp_path: Path) -> None:
        """When the API key is missing, review shows a clean error."""
        project = _make_project(tmp_path)
        runner = CliRunner()

        failing_client = _FakeLLMClient()

        def _fail_ensure() -> None:
            raise ValueError("Set GEMINI_API_KEY or GOOGLE_API_KEY environment variable")

        failing_client._ensure_client = _fail_ensure  # type: ignore[assignment]
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=failing_client,
        ):
            result = runner.invoke(cli, ["harness-review", str(project)])
        assert result.exit_code != 0
        assert "GEMINI_API_KEY" in result.output or "API" in result.output

    def test_missing_import_error(self, tmp_path: Path) -> None:
        """When LLM deps are not installed, review shows a clean error."""
        project = _make_project(tmp_path)
        runner = CliRunner()

        failing_client = _FakeLLMClient()

        def _fail_ensure() -> None:
            raise ImportError("LLM dependencies not installed")

        failing_client._ensure_client = _fail_ensure  # type: ignore[assignment]
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=failing_client,
        ):
            result = runner.invoke(cli, ["harness-review", str(project)])
        assert result.exit_code != 0
        assert "not installed" in result.output.lower() or "dependencies" in result.output.lower()


class TestReviewUnreviewedComponents:
    def test_unreviewed_component_in_terminal(self, tmp_path: Path) -> None:
        """Components whose review failed show as NOT REVIEWED."""
        project = _make_project(tmp_path)
        runner = CliRunner()

        error_client = _FakeLLMClient()

        def _unreadable(system: str, prompt: str) -> str:
            error_client.calls_total += 1
            error_client.calls_succeeded += 1
            # Return gibberish that the parser can't interpret as a review
            return "I'm sorry, I can't help with that."

        error_client.generate = _unreadable  # type: ignore[assignment]
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=error_client,
        ):
            result = runner.invoke(cli, ["harness-review", str(project)])
        assert result.exit_code == 0, result.output
        assert "NOT REVIEWED" in result.output or "not reviewed" in result.output.lower()

    def test_unreviewed_component_in_json(self, tmp_path: Path) -> None:
        """Unreviewed components are listed in the JSON output."""
        project = _make_project(tmp_path)
        runner = CliRunner()

        error_client = _FakeLLMClient()

        def _unreadable(system: str, prompt: str) -> str:
            error_client.calls_total += 1
            error_client.calls_succeeded += 1
            return "I'm sorry, I can't help with that."

        error_client.generate = _unreadable  # type: ignore[assignment]
        with patch(
            "harness_eval.utils.llm.create_client",
            return_value=error_client,
        ):
            result = runner.invoke(
                cli,
                ["harness-review", str(project), "--format", "json"],
            )
        assert result.exit_code == 0, result.output
        data = json.loads(result.stdout)
        assert len(data["unreviewed"]) > 0
