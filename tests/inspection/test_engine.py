"""Tests for inspection engine functionality."""

from __future__ import annotations

from harness_eval.inspection.types import RuleCategory


class TestDeprecatedRules:
    def test_removed_rule_warns_not_errors(self, caplog) -> None:
        from harness_eval.inspection.engine import _warn_unknown_config_rules, _warned_config_rules

        _warned_config_rules.discard("mcp/duplicate-server")
        with caplog.at_level("WARNING"):
            _warn_unknown_config_rules({"mcp/duplicate-server": "warning"})
        assert "mcp/duplicate-server" in caplog.text
        assert "mcp/json-duplicate-keys" in caplog.text
        assert "now covered by" not in caplog.text

    def test_explanation_message_ends_with_one_period(self, caplog) -> None:
        from harness_eval.inspection.engine import _warn_unknown_config_rules, _warned_config_rules

        _warned_config_rules.discard("agent/model-specified")
        with caplog.at_level("WARNING"):
            _warn_unknown_config_rules({"agent/model-specified": "warning"})
        assert "omitted." in caplog.text
        assert ".." not in caplog.text


class TestParseErrorCategory:
    """Bug #1: _parse_errors_to_findings used error message string as category."""

    def test_parse_error_uses_structural_category(self) -> None:
        from harness_eval.inspection.engine import lint

        result = lint("/nonexistent/skill/path")
        for diag in result.diagnostics:
            if diag.rule_id == "parser":
                assert diag.category == "structural" or diag.category == RuleCategory.STRUCTURAL
