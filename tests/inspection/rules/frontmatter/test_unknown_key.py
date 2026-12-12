"""Tests for frontmatter/unknown-key rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.config.presets import autonomy_rules, gate_rules, lint_rules
from harness_eval.core.types import ComponentType
from harness_eval.inspection.engine import lint
from harness_eval.inspection.registry import get_all_rules
from harness_eval.inspection.rules.frontmatter._keys import KNOWN_KEYS, known_keys_for
from harness_eval.inspection.types import Severity
from tests.inspection.rules._helpers import diags, listed_rule, scan

UNKNOWN_KEY = "frontmatter/unknown-key"
NEAR_MISS = "frontmatter/near-miss-key"


def _skill_repo(tmp_path: Path, frontmatter: str, *, where: str = ".claude/skills") -> Path:
    root = tmp_path / "repo"
    skill = root / where / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f"---\n{frontmatter}---\n\n# Deploy\n\nDeploy the service.\n")
    return root


_BASE = "name: deploy\ndescription: Deploy the service to staging.\n"


def _unknown(root: Path, extra: dict[str, str] | None = None) -> list:
    return diags(scan(root, {UNKNOWN_KEY: "warning", **(extra or {})}), UNKNOWN_KEY)


class TestRegistration:
    def test_listed_with_its_effect_and_tier(self) -> None:
        entry = listed_rule(UNKNOWN_KEY)
        assert entry["effect"] == "advice"
        assert entry["tier"] == "advisory"
        assert entry["severity"] == "warning"
        assert entry["target"] == "skill"
        assert entry["fixable"] is False

    def test_claude_code_only(self) -> None:
        by_id = {r.meta.id: r for r in get_all_rules()}
        assert by_id[UNKNOWN_KEY].meta.tools == ("claude",)

    def test_runs_in_lint_only(self) -> None:
        assert UNKNOWN_KEY in lint_rules()
        assert UNKNOWN_KEY not in autonomy_rules()
        assert UNKNOWN_KEY not in gate_rules(include_provisional=True)


class TestFrontmatterUnknownKey:
    def test_alias_keys_are_warnings_with_a_hint(self, tmp_path: Path) -> None:
        root = _skill_repo(tmp_path, _BASE + "tools: Bash\nargument-hint: env\nlicence: MIT\n")
        found = _unknown(root)
        assert [(d.data["key"], d.data["expected"]) for d in found] == [
            ("tools", "allowed-tools"),
            ("licence", "license"),
        ]
        assert all(d.severity == Severity.WARNING for d in found)
        assert all(d.message_id == "misspelt" for d in found)
        assert "Did you mean 'allowed-tools'?" in found[0].message
        assert "ignored without an error" in found[0].message
        assert [d.location.start_line for d in found] == [4, 6]
        assert all(d.fix is None for d in found)
        assert all(d.rule_effect == "advice" for d in found)

    def test_close_match_is_a_warning(self, tmp_path: Path) -> None:
        root = _skill_repo(tmp_path, _BASE + "descripton: Typo.\nallowed-tool: Read\nhook: x\n")
        found = _unknown(root)
        assert {d.data["key"]: d.data["expected"] for d in found} == {
            "descripton": "description",
            "allowed-tool": "allowed-tools",
            "hook": "hooks",
        }
        assert all(d.severity == Severity.WARNING for d in found)

    def test_unrelated_key_is_info_and_points_at_metadata(self, tmp_path: Path) -> None:
        root = _skill_repo(tmp_path, _BASE + "author: Jo\n")
        found = _unknown(root)
        assert [d.data for d in found] == [{"keys": "'author'", "count": 1}]
        assert found[0].severity == Severity.INFO
        assert found[0].message_id == "unknown"
        assert found[0].location.start_line == 4
        assert "Frontmatter key 'author' is not a key Claude Code reads" in found[0].message
        assert "Custom data belongs under 'metadata'" in found[0].message
        assert "Did you mean" not in found[0].message

    def test_unrelated_keys_of_one_skill_are_one_finding(self, tmp_path: Path) -> None:
        root = _skill_repo(tmp_path, _BASE + "when: always\ntags: [a, b]\norder: 3\n")
        found = _unknown(root)
        assert [d.data for d in found] == [{"keys": "'when', 'tags', 'order'", "count": 3}]
        assert found[0].severity == Severity.INFO
        assert found[0].message_id == "unknown_many"
        assert found[0].location.start_line == 4
        assert "Frontmatter keys 'when', 'tags', 'order' are not keys" in found[0].message

    def test_unrelated_key_stays_info_under_strict(self, tmp_path: Path) -> None:
        root = _skill_repo(tmp_path, _BASE + "author: Jo\ntools: Bash\n")
        found = {
            d.message_id: d.severity for d in diags(scan(root, {UNKNOWN_KEY: "error"}), UNKNOWN_KEY)
        }
        assert found == {"unknown": Severity.INFO, "misspelt": Severity.ERROR}

    def test_every_documented_key_is_accepted(self, tmp_path: Path) -> None:
        keys = sorted(KNOWN_KEYS[ComponentType.SKILL])
        body = "".join(
            f"{k}: x\n" for k in keys if k not in ("name", "description", "metadata", "hooks")
        )
        root = _skill_repo(tmp_path, _BASE + body + "metadata:\n  a: b\n")
        assert _unknown(root) == []

    def test_keys_the_skills_reference_documents(self) -> None:

        documented = {
            "when_to_use",
            "arguments",
            "disallowed-tools",
            "background",
            "shell",
            "argument-hint",
            "allowed-tools",
            "license",
            "compatibility",
            "metadata",
        }
        assert documented <= KNOWN_KEYS[ComponentType.SKILL]

    def test_keys_under_metadata_are_free_form(self, tmp_path: Path) -> None:
        root = _skill_repo(
            tmp_path, _BASE + "metadata:\n  tools: internal\n  licence: x\n  author: Jo\n"
        )
        assert _unknown(root) == []

    def test_near_miss_variants_are_reported_once_by_near_miss_key(self, tmp_path: Path) -> None:
        root = _skill_repo(
            tmp_path, _BASE + "allowed_tools: Read\nArgument_Hint: x\nwhen-to-use: y\n"
        )
        results = scan(root, {UNKNOWN_KEY: "warning", NEAR_MISS: "error"})
        assert diags(results, UNKNOWN_KEY) == []
        assert sorted(d.data["expected"] for d in diags(results, NEAR_MISS)) == [
            "allowed-tools",
            "argument-hint",
            "when_to_use",
        ]

    def test_unknown_client_is_silent(self, tmp_path: Path) -> None:
        # A root-level skills/ directory is the portable layout: no client is implied.
        root = _skill_repo(tmp_path, _BASE + "tools: Bash\nlicence: MIT\n", where="skills")
        assert _unknown(root) == []
        assert known_keys_for(None, ComponentType.SKILL) is None

    def test_other_client_is_silent(self, tmp_path: Path) -> None:
        skill = tmp_path / "deploy"
        skill.mkdir()
        (skill / "SKILL.md").write_text(f"---\n{_BASE}tools: Bash\nlicence: MIT\n---\n\nBody.\n")
        for tool in ("cursor", "gemini", "codex", None):
            result = lint(str(skill), {UNKNOWN_KEY: "warning"}, source_tool=tool)
            assert diags(result, UNKNOWN_KEY) == []
        result = lint(str(skill), {UNKNOWN_KEY: "warning"}, source_tool="claude")
        assert len(diags(result, UNKNOWN_KEY)) == 2

    def test_clean_skill_and_missing_frontmatter(self, tmp_path: Path) -> None:
        assert _unknown(_skill_repo(tmp_path, _BASE)) == []
        other = tmp_path / "plain"
        other.mkdir()
        (other / "SKILL.md").write_text("# No frontmatter\n\nBody.\n")
        assert (
            diags(lint(str(other), {UNKNOWN_KEY: "warning"}, source_tool="claude"), UNKNOWN_KEY)
            == []
        )

    def test_does_not_run_on_commands_or_agents(self, tmp_path: Path) -> None:
        root = _skill_repo(tmp_path, _BASE)
        commands = root / ".claude" / "commands"
        commands.mkdir()
        (commands / "ship.md").write_text("---\ndescription: Ship.\nlicence: MIT\n---\nShip.\n")
        agents = root / ".claude" / "agents"
        agents.mkdir()
        (agents / "helper.md").write_text(
            "---\nname: helper\ndescription: Helps.\nlicence: MIT\n---\nHelp.\n"
        )
        assert _unknown(root) == []
