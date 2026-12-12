"""Tests for hooks/permission-ask-shadowed rule."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from harness_eval.cli import cli
from harness_eval.config.presets import autonomy_rules, gate_rules, lint_rules
from harness_eval.inspection.engine import lint_hooks
from harness_eval.inspection.registry import get_all_rules
from harness_eval.inspection.types import Severity
from tests.inspection.rules._helpers import diags, listed_rule, scan

ASK_SHADOWED = "hooks/permission-ask-shadowed"
CONTRADICTION = "hooks/permission-contradiction"


def _settings(tmp_path: Path, data: dict | str) -> Path:
    d = tmp_path / ".claude"
    d.mkdir(exist_ok=True)
    p = d / "settings.json"
    p.write_text(data if isinstance(data, str) else json.dumps(data))
    return p


def _ask_shadowed(p: Path) -> list:
    return diags(lint_hooks(str(p), {ASK_SHADOWED: "warning"}, source_tool="claude"), ASK_SHADOWED)


class TestRegistration:
    def test_listed_with_its_effect_and_tier(self) -> None:
        entry = listed_rule(ASK_SHADOWED)
        assert entry["effect"] == "block"
        assert entry["tier"] == "provisional"
        assert entry["severity"] == "warning"
        assert entry["target"] == "hooks"
        assert entry["fixable"] is False

    def test_claude_code_only(self) -> None:
        by_id = {r.meta.id: r for r in get_all_rules()}
        assert by_id[ASK_SHADOWED].meta.tools == ("claude",)

    def test_runs_where_a_provisional_block_rule_runs(self) -> None:
        assert ASK_SHADOWED in autonomy_rules()
        assert ASK_SHADOWED not in gate_rules()
        assert ASK_SHADOWED in gate_rules(include_provisional=True)
        assert ASK_SHADOWED not in lint_rules()


class TestPermissionAskShadowed:
    def test_exact_match(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {"permissions": {"allow": ["Bash(git status)", "Read"], "ask": ["Bash(git status)"]}},
        )
        found = _ask_shadowed(p)
        assert len(found) == 1
        assert found[0].severity == Severity.WARNING
        assert found[0].data == {"allow": "Bash(git status)", "ask": "Bash(git status)"}
        assert "the ask rule takes precedence" in found[0].message
        assert "never auto-approves" in found[0].message
        assert found[0].rule_effect == "block"

    def test_bare_tool_ask_covers_scoped_allow(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash(npm test)"], "ask": ["Bash"]}})
        found = _ask_shadowed(p)
        assert [d.data["ask"] for d in found] == ["Bash"]

    def test_broader_glob_ask_covers_allow(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {"permissions": {"allow": ["Bash(git commit:*)"], "ask": ["Bash(git:*)"]}},
        )
        assert len(_ask_shadowed(p)) == 1

    def test_space_and_colon_wildcards_are_the_same_pattern(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path, {"permissions": {"allow": ["Bash(git status)"], "ask": ["Bash(git *)"]}}
        )
        assert len(_ask_shadowed(p)) == 1

    def test_trailing_wildcard_needs_a_word_boundary(self, tmp_path: Path) -> None:
        # `rm:*` is `rm *`: it matches `rm` and `rm <args>`, never `rmdir`.
        p = _settings(
            tmp_path,
            {
                "permissions": {
                    "allow": ["Bash(rmdir:*)", "Bash(rmdir build)", "Bash(gitk)", "Bash(lsof -i)"],
                    "ask": ["Bash(rm:*)", "Bash(git *)", "Bash(ls:*)"],
                }
            },
        )
        assert _ask_shadowed(p) == []

    def test_trailing_wildcard_matches_the_bare_command(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash(git)"], "ask": ["Bash(git *)"]}})
        assert len(_ask_shadowed(p)) == 1

    def test_narrower_ask_is_the_normal_carve_out(self, tmp_path: Path) -> None:
        # "allow git, but ask before a push" works as written: only pushes prompt.
        p = _settings(
            tmp_path, {"permissions": {"allow": ["Bash(git:*)"], "ask": ["Bash(git push:*)"]}}
        )
        assert _ask_shadowed(p) == []

    def test_bare_allow_is_wider_than_scoped_ask(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash"], "ask": ["Bash(rm:*)"]}})
        assert _ask_shadowed(p) == []

    def test_disjoint_and_other_tool(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {"permissions": {"allow": ["Bash(git:*)", "Read"], "ask": ["Bash(rm:*)", "Edit"]}},
        )
        assert _ask_shadowed(p) == []

    def test_no_ask_list(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash(git:*)"]}})
        assert _ask_shadowed(p) == []

    def test_malformed_lists_and_files_are_silent(self, tmp_path: Path) -> None:
        for data in (
            {"permissions": {"allow": ["Bash"], "ask": "Bash"}},
            {"permissions": {"allow": "Bash", "ask": ["Bash"]}},
            {"permissions": {"allow": [1, None], "ask": [{"x": 1}]}},
            {"permissions": ["allow"]},
            "{not json",
            "",
        ):
            assert _ask_shadowed(_settings(tmp_path, data)) == []

    def test_one_finding_per_allow_entry(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {
                "permissions": {
                    "allow": ["Bash(git status)", "Bash(git status)", "Bash(git log)"],
                    "ask": ["Bash(git:*)", "Bash"],
                }
            },
        )
        found = _ask_shadowed(p)
        assert sorted(d.data["allow"] for d in found) == ["Bash(git log)", "Bash(git status)"]
        assert {d.data["ask"] for d in found} == {"Bash(git:*)"}

    def test_deny_covered_entry_is_left_to_permission_contradiction(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {
                "permissions": {
                    "allow": ["Bash(rm -rf build)"],
                    "ask": ["Bash(rm:*)"],
                    "deny": ["Bash(rm:*)"],
                }
            },
        )
        result = lint_hooks(str(p), {ASK_SHADOWED: "warning", CONTRADICTION: "warning"})
        assert diags(result, ASK_SHADOWED) == []
        assert len(diags(result, CONTRADICTION)) == 1

    def test_location_is_the_allow_entry_line(self, tmp_path: Path) -> None:
        text = (
            "{\n"
            '  "permissions": {\n'
            '    "ask": ["Bash(git push:*)"],\n'
            '    "allow": [\n'
            '      "Read",\n'
            '      "Bash(git push:*)"\n'
            "    ]\n"
            "  }\n"
            "}\n"
        )
        found = _ask_shadowed(_settings(tmp_path, text))
        assert len(found) == 1
        assert found[0].location.start_line == 6

    def test_other_assistants_settings_are_not_read(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash"], "ask": ["Bash"]}})
        result = lint_hooks(str(p), {ASK_SHADOWED: "warning"}, source_tool="cursor")
        assert diags(result, ASK_SHADOWED) == []

    def test_inline_comment_cannot_suppress_a_block_rule(self, tmp_path: Path) -> None:
        root = tmp_path / "repo"
        root.mkdir()
        _settings(root, {"permissions": {"allow": ["Bash(ls)"], "ask": ["Bash(ls)"]}})
        assert len(diags(scan(root, {ASK_SHADOWED: "warning"}), ASK_SHADOWED)) == 1

    def test_autonomy_fails_on_the_shadowed_allow_entry(self, tmp_path: Path) -> None:
        root = tmp_path / "repo"
        root.mkdir()
        _settings(root, {"permissions": {"allow": ["Bash(ls)"], "ask": ["Bash(ls)"]}})
        result = CliRunner().invoke(cli, ["harness-autonomy", str(root), "--format", "json"])
        data = json.loads(result.output)
        assert ASK_SHADOWED in json.dumps(data)
        assert result.exit_code == 1
