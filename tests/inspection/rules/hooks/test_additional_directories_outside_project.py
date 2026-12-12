"""hooks/additional-directories-outside-project: file access granted outside the project."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_eval.config.presets import autonomy_rules, gate_rules, lint_rules, security_rules
from harness_eval.inspection.engine import lint_hooks
from harness_eval.inspection.rules.hooks.additional_directories_outside_project import (
    outside_project,
)
from tests.inspection.rules._helpers import diags, listed_rule

RULE = "hooks/additional-directories-outside-project"


def _settings(tmp_path: Path, data: dict | str) -> Path:
    d = tmp_path / ".claude"
    d.mkdir(exist_ok=True)
    p = d / "settings.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def _found(p: Path, source_tool: str | None = "claude") -> list:
    return diags(lint_hooks(str(p), {RULE: "warning"}, source_tool=source_tool), RULE)


class TestRegistration:
    def test_listed_as_a_policy_fact(self) -> None:
        entry = listed_rule(RULE)
        assert entry["effect"] == "policy"
        assert entry["tier"] == "provisional"
        assert entry["target"] == "hooks"

    def test_selected_by_autonomy_and_security_never_by_the_gate(self) -> None:
        assert RULE in autonomy_rules()
        assert RULE in security_rules()
        assert RULE not in gate_rules(include_provisional=True)
        assert RULE not in lint_rules()


class TestOutsideProject:
    @pytest.mark.parametrize(
        "entry",
        [
            "/srv/data",
            "~",
            "~/notes",
            "$HOME/x",
            "${HOME}/x",
            "..",
            "../shared",
            "docs/../../x",
            "C:\\Users\\me",
            "c:/work",
            "..\\sibling",
        ],
    )
    def test_outside(self, entry: str) -> None:
        assert outside_project(entry)

    @pytest.mark.parametrize("entry", ["", ".", "docs", "./docs", "a/../b", "packages/app/src"])
    def test_inside(self, entry: str) -> None:
        assert not outside_project(entry)


class TestRule:
    def test_reports_each_outside_entry_with_its_line(self, tmp_path: Path) -> None:
        text = (
            '{\n  "permissions": {\n    "additionalDirectories": [\n'
            '      "./docs",\n      "../shared",\n      "~/notes"\n    ]\n  }\n}\n'
        )
        found = _found(_settings(tmp_path, text))
        assert [(d.data["dir"], d.location.start_line) for d in found] == [
            ("../shared", 5),
            ("~/notes", 6),
        ]

    def test_inside_entries_only(self, tmp_path: Path) -> None:
        data = {"permissions": {"additionalDirectories": ["docs", "./packages/app"]}}
        assert _found(_settings(tmp_path, data)) == []

    def test_a_repeated_entry_is_reported_once(self, tmp_path: Path) -> None:
        data = {"permissions": {"additionalDirectories": ["../x", "../x"]}}
        assert len(_found(_settings(tmp_path, data))) == 1

    def test_other_clients_settings_are_not_read(self, tmp_path: Path) -> None:
        data = {"permissions": {"additionalDirectories": ["/srv"]}}
        assert _found(_settings(tmp_path, data), source_tool="gemini") == []

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "not json",
            "[]",
            '{"permissions": []}',
            '{"permissions": {"additionalDirectories": "/srv"}}',
            '{"permissions": {"additionalDirectories": [1, null, {"a": "/srv"}]}}',
        ],
    )
    def test_malformed_settings_do_not_crash(self, tmp_path: Path, text: str) -> None:
        assert _found(_settings(tmp_path, text)) == []
