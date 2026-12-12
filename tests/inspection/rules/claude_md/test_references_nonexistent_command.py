"""Tests for claude-md/references-nonexistent-command rule."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness_eval.config.presets import autonomy_rules, gate_rules, lint_rules
from harness_eval.inspection.engine import lint_claude_md
from harness_eval.inspection.registry import get_all_rules
from harness_eval.inspection.types import Severity
from tests.inspection.rules._helpers import diags, listed_rule, scan

MISSING_COMMAND = "claude-md/references-nonexistent-command"


def _repo(tmp_path: Path, claude_md: str) -> Path:
    """A Claude Code setup with a `deploy` skill and a `ship` command."""
    root = tmp_path / "repo"
    skill = root / ".claude" / "skills" / "deploy"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(
        "---\nname: deploy\ndescription: Deploy the service to staging.\n---\n\nDeploy it.\n"
    )
    commands = root / ".claude" / "commands"
    commands.mkdir()
    (commands / "ship.md").write_text("---\ndescription: Ship the branch.\n---\nShip it.\n")
    (root / "CLAUDE.md").write_text(claude_md)
    return root


def _missing(root: Path) -> list:
    return diags(scan(root, {MISSING_COMMAND: "warning"}), MISSING_COMMAND)


def _missing_names(tmp_path: Path, claude_md: str) -> list[str]:
    return [d.data["name"] for d in _missing(_repo(tmp_path, claude_md))]


class TestRegistration:
    def test_listed_with_its_effect_and_tier(self) -> None:
        entry = listed_rule(MISSING_COMMAND)
        assert entry["effect"] == "advice"
        assert entry["tier"] == "advisory"
        assert entry["severity"] == "warning"
        assert entry["target"] == "claude_md"
        assert entry["fixable"] is False

    def test_claude_code_only(self) -> None:
        by_id = {r.meta.id: r for r in get_all_rules()}
        assert by_id[MISSING_COMMAND].meta.tools == ("claude",)

    def test_runs_in_lint_only(self) -> None:
        assert MISSING_COMMAND in lint_rules()
        assert MISSING_COMMAND not in autonomy_rules()
        assert MISSING_COMMAND not in gate_rules(include_provisional=True)


class TestClaudeMdReferencesNonexistentCommand:
    def test_fires_on_a_missing_command_and_not_on_existing_ones(self, tmp_path: Path) -> None:
        root = _repo(
            tmp_path,
            "# Project\n\nBefore committing, run /lint-all and then use the notes skill.\n"
            "Always invoke /deploy for deployments, then run /ship.\n",
        )
        found = _missing(root)
        assert len(found) == 1
        d = found[0]
        assert d.data == {"name": "lint-all", "line": 3}
        assert d.location.start_line == 3
        assert d.location.file.endswith("CLAUDE.md")
        assert d.severity == Severity.WARNING
        assert "'/lint-all' on line 3" in d.message
        assert "points at nothing" in d.message
        assert d.rule_effect == "advice"

    def test_setup_that_defines_nothing_is_reported_at_info(self, tmp_path: Path) -> None:
        # No sibling command or skill: the name may well come from user-level
        # configuration, so the finding is an observation, not a warning.
        root = tmp_path / "repo"
        root.mkdir()
        (root / "CLAUDE.md").write_text("Always run /deploy-all after a merge.\n")
        found = _missing(root)
        assert [d.data["name"] for d in found] == ["deploy-all"]
        assert found[0].severity == Severity.INFO
        strict = diags(scan(root, {MISSING_COMMAND: "error"}), MISSING_COMMAND)
        assert [d.severity for d in strict] == [Severity.INFO]

    def test_message_allows_for_a_command_defined_outside_the_repository(
        self, tmp_path: Path
    ) -> None:
        found = _missing(_repo(tmp_path, "Before committing, run /lint-all.\n"))
        assert "unless a plugin or user-level configuration provides the command" in (
            found[0].message
        )
        assert "/plugin:command" in found[0].suggestion

    def test_preset_can_raise_the_warning(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "Before committing, run /lint-all.\n")
        strict = diags(scan(root, {MISSING_COMMAND: "error"}), MISSING_COMMAND)
        assert [d.severity for d in strict] == [Severity.ERROR]

    def test_agent_name_is_not_reported(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "For research, use /researcher.\n")
        agents = root / ".claude" / "agents"
        agents.mkdir()
        (agents / "researcher.md").write_text(
            "---\nname: researcher\ndescription: Researches.\n---\nResearch.\n"
        )
        assert _missing(root) == []

    def test_command_prefixed_with_the_repositorys_own_plugin_name(self, tmp_path: Path) -> None:
        # A plugin can register commands from code; they are not files in commands/.
        root = _repo(tmp_path, "To check rendering, run /acme-tools-pane, then run /lint-all.\n")
        (root / ".claude-plugin").mkdir()
        (root / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "acme-tools"}))
        assert [d.data["name"] for d in _missing(root)] == ["lint-all"]

    def test_did_you_mean_names_a_close_command_or_skill(self, tmp_path: Path) -> None:
        found = _missing(_repo(tmp_path, "After a merge, run /deploys.\nThen run /shipp.\n"))
        assert [(d.data["name"], d.data["suggestion"]) for d in found] == [
            ("deploys", "deploy"),
            ("shipp", "ship"),
        ]
        assert "Did you mean '/deploy'?" in found[0].message

    @pytest.mark.parametrize(
        "sentence",
        [
            "Before committing, run /lint-all.",
            "Runs /lint-all on every change.",
            "When done, invoke /lint-all.",
            "Always execute the /lint-all command first.",
            "For style questions use `/lint-all`.",
            "A failing build triggers /lint-all.",
            "The hook auto-calls /lint-all.",
            "For cleanup, delegate to /lint-all.",
            "First build, then run /lint-all.",
        ],
    )
    def test_verbs_that_count(self, tmp_path: Path, sentence: str) -> None:
        assert _missing_names(tmp_path, sentence + "\n") == ["lint-all"]

    def test_backticked_invocation_counts(self, tmp_path: Path) -> None:
        assert _missing_names(tmp_path, "When done, invoke `/release-check`.\n") == [
            "release-check"
        ]

    def test_one_finding_per_name_at_its_first_line(self, tmp_path: Path) -> None:
        found = _missing(_repo(tmp_path, "Intro.\nRun /lint-all.\n\nThen run /lint-all again.\n"))
        assert [(d.data["name"], d.data["line"]) for d in found] == [("lint-all", 2)]

    @pytest.mark.parametrize(
        "text",
        [
            # built-in commands and bundled skills
            "When context is long, run /compact. Then run /review and use /security-review.\n",
            "After a change, run /verify and then run /code-review.\n",
            # filesystem paths, with one segment or several
            "Use /tmp for scratch files and run /usr/bin/env to check.\n",
            "Then run /opt/tools/check.sh and use /etc for nothing.\n",
            # URLs and routes
            "Use https://example.com/deploy-all and run http://localhost:8080/lint-all.\n",
            "Call /health to check the server, then use /api/v1/users.\n",
            "Then call /status-check endpoint.\n",
            "Then use /users (GET) for the list.\n",
            "After boot, call /healthz until the service answers.\n",
            # dotted names and further path segments
            "Run /setup.py and then run /lint-all/now.\n",
            # namespaced plugin commands cannot be resolved from the repository
            "Before a PR, run /toolkit:review-pr and use /ship:review.\n",
            "Models without tool use need the explicit form: use the `/skill:` prefix.\n",
            # a family of commands or a placeholder, not one name
            "Always use `/fk-*` skills and run /gen-<name> per module.\n",
            # a quoted note or callout
            "> Profile not configured. Run `/make-profile` to generate your profile.\n",
            # verbs as often said of a route or an app as of a command
            "Then /metrics gets scraped. Start /dashboard in the browser.\n",
            "Launch /storybook and type /status-page into the address bar.\n",
            # a bare mention, a list item, a heading: not an invocation
            "The /lint-all command was removed last year.\n",
            "- /lint-all - old linter\n- /dashboard - main page\n",
            "/lint-all\n",
            # quoted display text and phrasing addressed to the human
            'Print "Run /lint-all first." when the tree is dirty.\n',
            "Tell the user to run /lint-all manually.\n",
            # fenced code and HTML comments are not instructions
            "Example:\n\n```\nrun /lint-all\n```\n\n~~~sh\nrun /lint-all\n~~~\n",
            "<!-- run /lint-all\n then run /other-thing -->\nNothing here.\n",
        ],
    )
    def test_silent(self, tmp_path: Path, text: str) -> None:
        assert _missing_names(tmp_path, text) == []

    def test_ordinary_development_vocabulary_does_not_silence(self, tmp_path: Path) -> None:
        text = (
            "Before opening a pull request, run /lint-all.\n"
            "After changing the API server, run /regen-client.\n"
            "The hook auto-calls /todo-sync for every finding.\n"
        )
        assert _missing_names(tmp_path, text) == ["lint-all", "regen-client", "todo-sync"]

    def test_line_number_survives_a_code_fence(self, tmp_path: Path) -> None:
        found = _missing(_repo(tmp_path, "# T\n\n```sh\nrun /nope\n```\n\nThen run /lint-all.\n"))
        assert [(d.data["name"], d.data["line"]) for d in found] == [("lint-all", 7)]

    def test_top_level_directory_is_a_path_not_a_command(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "After editing, run /scripts and then run /lint-all.\n")
        (root / "scripts").mkdir()
        assert [d.data["name"] for d in _missing(root)] == ["lint-all"]

    def test_name_matches_case_insensitively(self, tmp_path: Path) -> None:
        assert _missing_names(tmp_path, "Then run /Deploy and run /SHIP.\n") == []

    def test_skill_known_by_frontmatter_name(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "Then run /publish-docs.\n")
        skill = root / ".claude" / "skills" / "docs-dir"
        skill.mkdir()
        (skill / "SKILL.md").write_text(
            "---\nname: publish-docs\ndescription: Publish the docs.\n---\n\nPublish.\n"
        )
        assert _missing(root) == []

    def test_plugin_layout_command_resolves(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "Then run /harness-check.\n")
        (root / "commands").mkdir()
        (root / "commands" / "harness-check.md").write_text("---\ndescription: Check.\n---\nGo.\n")
        assert _missing(root) == []

    def test_silent_when_the_project_enables_plugins(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "Before committing, run /lint-all.\n")
        (root / ".claude" / "settings.json").write_text(
            json.dumps({"enabledPlugins": {"linters@team-tools": True}})
        )
        assert _missing(root) == []

    def test_disabled_plugin_entry_does_not_silence(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "Before committing, run /lint-all.\n")
        (root / ".claude" / "settings.json").write_text(
            json.dumps({"enabledPlugins": {"linters@team-tools": False}})
        )
        assert len(_missing(root)) == 1

    def test_name_the_file_itself_catalogs_is_not_reported(self, tmp_path: Path) -> None:
        # Jobs routed through one skill, named with a slash in the file's own table.
        text = (
            "| Job | When |\n|---|---|\n| `/validate` | results arrived |\n\n"
            "- **/triage** - sort the inbox\n\n"
            "When results arrive, run the `/validate` job, then run /triage and run /lint-all.\n"
        )
        assert _missing_names(tmp_path, text) == ["lint-all"]

    def test_only_the_root_context_file_is_checked(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "# Project\n\nNothing to invoke.\n")
        nested = root / "templates" / "seo-agent"
        nested.mkdir(parents=True)
        (nested / "CLAUDE.md").write_text("Audit pages first: use /seo-audit.\n")
        assert _missing(root) == []
        # Scanned on its own, the template is a setup and its file is the root one.
        assert [d.data["name"] for d in _missing(nested)] == ["seo-audit"]

    def test_dot_claude_context_file_is_checked(self, tmp_path: Path) -> None:
        root = _repo(tmp_path, "# Project\n")
        (root / ".claude" / "CLAUDE.md").write_text("Before committing, run /lint-all.\n")
        found = _missing(root)
        assert [d.data["name"] for d in found] == ["lint-all"]
        assert Path(found[0].location.file).parts[-2:] == (".claude", "CLAUDE.md")

    def test_other_assistants_context_files_are_not_checked(self, tmp_path: Path) -> None:
        root = tmp_path / "repo"
        root.mkdir()
        (root / "AGENTS.md").write_text("Before committing, run /lint-all.\n")
        (root / "GEMINI.md").write_text("Before committing, run /lint-all.\n")
        (root / ".cursorrules").write_text("Before committing, run /lint-all.\n")
        assert _missing(root) == []

    def test_lone_file_without_a_setup_is_silent(self, tmp_path: Path) -> None:

        f = tmp_path / "CLAUDE.md"
        f.write_text("Before committing, run /lint-all.\n")
        result = lint_claude_md(str(f), {MISSING_COMMAND: "warning"})
        assert diags(result, MISSING_COMMAND) == []

    def test_inline_suppression(self, tmp_path: Path) -> None:
        root = _repo(
            tmp_path,
            "<!-- evaluator-ignore: claude-md/references-nonexistent-command -->\n"
            "Before committing, run /lint-all.\n",
        )
        assert _missing(root) == []
