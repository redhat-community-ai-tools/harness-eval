"""Tests for the configurable skill token budget (``--skill-token-budget``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from harness_eval.cli import cli
from harness_eval.config.presets import lint_rules, with_skill_token_budget
from harness_eval.inspection.engine import lint

RULE_ID = "content/token-budget"

# About 1500 tokens with either tokenizer (6000+ characters of plain words),
# on few lines so the 500-line limit stays out of the way.
_BODY = (
    "# Steps\n\n" + ("Run the checks and read the output before you change anything. " * 100) + "\n"
)


def _skill(tmp_path: Path, body: str = _BODY) -> Path:
    skill_dir = tmp_path / ".claude" / "skills" / "roomy"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: roomy\ndescription: Use when the user asks to run the checks.\n---\n\n" + body
    )
    return skill_dir


def _findings(skill_dir: Path, config: Any) -> list[Any]:
    result = lint(str(skill_dir), {RULE_ID: config})
    return [d for d in result.diagnostics if d.rule_id == RULE_ID]


class TestRuleOption:
    def test_default_budget_accepts_the_skill(self, tmp_path: Path) -> None:
        assert _findings(_skill(tmp_path), "warning") == []

    def test_lower_budget_flags_the_skill(self, tmp_path: Path) -> None:
        (finding,) = _findings(_skill(tmp_path), ["warning", {"budget": 500}])
        assert "the budget set for this scan is 500" in finding.message
        assert "computed budget" not in finding.message

    def test_higher_budget_accepts_a_skill_over_the_default(self, tmp_path: Path) -> None:
        skill_dir = _skill(tmp_path, _BODY * 5)
        assert len(_findings(skill_dir, "warning")) == 1
        assert _findings(skill_dir, ["warning", {"budget": 20000}]) == []

    def test_numeric_option_is_still_the_concurrent_skill_count(self, tmp_path: Path) -> None:
        # 25000 / 50 concurrent = 500 tokens per skill.
        (finding,) = _findings(_skill(tmp_path), ["warning", 50])
        assert "computed budget is 500 (25000 / 50 concurrent" in finding.message

    def test_budget_wins_over_the_concurrent_count(self, tmp_path: Path) -> None:
        assert _findings(_skill(tmp_path), ["warning", 50, {"budget": 20000}]) == []

    @pytest.mark.parametrize("bad", [0, -5, "many", None, [1]])
    def test_unusable_budget_falls_back_to_the_default(self, tmp_path: Path, bad: Any) -> None:
        assert _findings(_skill(tmp_path), ["warning", {"budget": bad}]) == []

    def test_line_limit_is_unaffected(self, tmp_path: Path) -> None:
        skill_dir = _skill(tmp_path, "line\n" * 600)
        (finding,) = _findings(skill_dir, ["warning", {"budget": 20000}])
        assert "lines" in finding.message


class TestPresetHelper:
    def test_adds_the_budget_and_keeps_the_severity(self) -> None:
        rules = with_skill_token_budget(lint_rules("strict"), 3000)
        assert rules[RULE_ID] == ["error", {"budget": 3000}]

    def test_none_changes_nothing(self) -> None:
        assert with_skill_token_budget(lint_rules(), None) == lint_rules()

    def test_does_not_modify_its_input(self) -> None:
        rules = lint_rules()
        with_skill_token_budget(rules, 3000)
        assert rules == lint_rules()

    def test_keeps_existing_options(self) -> None:
        rules = with_skill_token_budget({RULE_ID: ["warning", 8]}, 3000)
        assert rules[RULE_ID] == ["warning", 8, {"budget": 3000}]

    @pytest.mark.parametrize("rules", [{}, {RULE_ID: "off"}])
    def test_does_not_turn_the_rule_on(self, rules: dict[str, Any]) -> None:
        assert with_skill_token_budget(rules, 3000) == rules


class TestLintOption:
    def _run(self, tmp_path: Path, *args: str) -> Any:
        _skill(tmp_path)
        return CliRunner().invoke(cli, ["harness-lint", str(tmp_path), *args])

    def test_default_run_is_clean(self, tmp_path: Path) -> None:
        result = self._run(tmp_path, "--fail-on-warning")
        assert result.exit_code == 0, result.output

    def test_lower_budget_reports_the_skill(self, tmp_path: Path) -> None:
        result = self._run(tmp_path, "--skill-token-budget", "500", "--fail-on-warning")
        assert result.exit_code == 1
        assert "the budget set for this scan is 500" in result.output

    def test_json_output_stays_one_document(self, tmp_path: Path) -> None:
        result = self._run(tmp_path, "--skill-token-budget", "500", "--format", "json")
        data = json.loads(result.stdout)
        messages = [
            d["message"]
            for items in data["inspection"].values()
            if isinstance(items, list)
            for target in items
            for d in target.get("findings", [])
        ]
        assert any("budget set for this scan is 500" in m for m in messages)

    @pytest.mark.parametrize("value", ["0", "-1", "lots"])
    def test_rejects_a_value_that_is_not_a_positive_integer(
        self, tmp_path: Path, value: str
    ) -> None:
        result = self._run(tmp_path, "--skill-token-budget", value)
        assert result.exit_code == 2
        assert "--skill-token-budget" in result.output
