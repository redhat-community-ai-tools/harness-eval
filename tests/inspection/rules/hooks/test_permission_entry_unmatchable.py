"""hooks/permission-entry-unmatchable: a permission entry that matches no tool call."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_eval.config.presets import autonomy_rules, gate_rules, lint_rules
from harness_eval.inspection.engine import lint_hooks
from harness_eval.inspection.types import Severity
from tests.inspection.rules._helpers import diags, listed_rule

RULE = "hooks/permission-entry-unmatchable"


def _settings(tmp_path: Path, permissions: dict | str) -> Path:
    d = tmp_path / ".claude"
    d.mkdir(exist_ok=True)
    p = d / "settings.json"
    text = permissions if isinstance(permissions, str) else json.dumps({"permissions": permissions})
    p.write_text(text, encoding="utf-8")
    return p


def _found(p: Path, source_tool: str | None = "claude") -> list:
    return diags(lint_hooks(str(p), {RULE: "error"}, source_tool=source_tool), RULE)


class TestRegistration:
    def test_listed_with_its_effect_and_tier(self) -> None:
        entry = listed_rule(RULE)
        assert entry["effect"] == "block"
        assert entry["tier"] == "provisional"
        assert entry["target"] == "hooks"

    def test_selected_by_autonomy_and_the_provisional_gate(self) -> None:
        assert RULE in autonomy_rules()
        assert RULE not in gate_rules()
        assert RULE in gate_rules(include_provisional=True)
        assert RULE not in lint_rules()


class TestCase:
    @pytest.mark.parametrize(
        ("entry", "tool", "expected"),
        [
            ("bash(rm -rf:*)", "bash", "Bash"),
            ("BASH", "BASH", "Bash"),
            ("webfetch(domain:example.com)", "webfetch", "WebFetch"),
            ("read(./.env)", "read", "Read"),
            ("Webfetch", "Webfetch", "WebFetch"),
        ],
    )
    def test_deny_entry_in_the_wrong_case(
        self, tmp_path: Path, entry: str, tool: str, expected: str
    ) -> None:
        found = _found(_settings(tmp_path, {"deny": [entry]}))
        assert len(found) == 1
        assert found[0].message_id == "case"
        assert found[0].data["tool"] == tool
        assert found[0].data["expected"] == expected
        assert "blocks nothing" in found[0].message
        assert found[0].severity is Severity.ERROR

    def test_each_list_states_its_own_consequence(self, tmp_path: Path) -> None:
        found = _found(_settings(tmp_path, {"deny": ["bash"], "ask": ["edit"], "allow": ["read"]}))
        assert [(d.data["list"], d.data["consequence"]) for d in found] == [
            ("deny", "blocks nothing"),
            ("ask", "never prompts"),
            ("allow", "approves nothing"),
        ]

    @pytest.mark.parametrize(
        "entry",
        [
            "Bash",
            "Bash(rm -rf:*)",
            "Read(./.env)",
            "WebFetch(domain:example.com)",
            "Bash(echo $(date))",
            "mcp__github__create_issue",
            "mcp__github__*",
            "mcp__GitHub",
            "SomeFutureTool(x)",  # unknown in every case: may be newer than the list
            "somefuturetool",
        ],
    )
    def test_valid_or_undecidable_entries_are_left_alone(self, tmp_path: Path, entry: str) -> None:
        assert (
            _found(_settings(tmp_path, {"deny": [entry], "ask": [entry], "allow": [entry]})) == []
        )


class TestUnclosed:
    @pytest.mark.parametrize("entry", ["Bash(rm -rf", "Read(./.env", "Bash(npm run test:*"])
    def test_unclosed_parenthesis(self, tmp_path: Path, entry: str) -> None:
        found = _found(_settings(tmp_path, {"deny": [entry]}))
        assert [d.message_id for d in found] == ["unclosed"]
        assert found[0].data["entry"] == entry

    def test_trailing_whitespace_is_not_an_unclosed_entry(self, tmp_path: Path) -> None:
        assert _found(_settings(tmp_path, {"deny": ["Bash(rm:*) "]})) == []


class TestReporting:
    def test_line_of_the_entry(self, tmp_path: Path) -> None:
        text = (
            '{\n  "permissions": {\n    "deny": [\n'
            '      "Bash(curl:*)",\n      "bash(rm:*)"\n    ]\n  }\n}\n'
        )
        found = _found(_settings(tmp_path, text))
        assert [d.location.start_line for d in found] == [5]

    def test_a_repeated_entry_is_reported_once_per_list(self, tmp_path: Path) -> None:
        found = _found(_settings(tmp_path, {"deny": ["bash", "bash"], "ask": ["bash"]}))
        assert [d.data["list"] for d in found] == ["deny", "ask"]

    def test_other_clients_settings_are_not_read(self, tmp_path: Path) -> None:
        assert _found(_settings(tmp_path, {"deny": ["bash"]}), source_tool="gemini") == []

    @pytest.mark.parametrize(
        "text",
        ["", "not json", "[]", '{"permissions": []}', '{"permissions": {"deny": "bash"}}'],
    )
    def test_malformed_settings_do_not_crash(self, tmp_path: Path, text: str) -> None:
        assert _found(_settings(tmp_path, text)) == []

    def test_non_string_entries_are_skipped(self, tmp_path: Path) -> None:
        found = _found(_settings(tmp_path, {"deny": [None, 3, {"x": 1}, "bash"]}))
        assert len(found) == 1
