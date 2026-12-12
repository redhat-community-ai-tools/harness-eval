"""Tests for the four rules added in v8: permission contradiction, prompt
disabled, local settings committed, and MCP cross-assistant divergence."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_hooks, lint_mcp_config
from harness_eval.inspection.rules.hooks.permission_contradiction import deny_covers_allow


def _settings(tmp_path: Path, data: dict, name: str = "settings.json") -> Path:
    d = tmp_path / ".claude"
    d.mkdir(exist_ok=True)
    p = d / name
    p.write_text(json.dumps(data))
    return p


def _hooks_diags(p: Path, rule: str) -> list:
    r = lint_hooks(str(p), {rule: "warning"})
    return [d for d in r.diagnostics if d.rule_id == rule]


class TestPermissionContradiction:
    RULE = "hooks/permission-contradiction"

    def test_covers(self) -> None:
        assert deny_covers_allow("Bash(rm:*)", "Bash(rm:*)")
        assert deny_covers_allow("Bash", "Bash(git:*)")
        assert deny_covers_allow("Bash(*)", "Bash(git:*)")
        assert deny_covers_allow("Bash(git:*)", "Bash(git commit:*)")
        assert not deny_covers_allow("Bash(git commit:*)", "Bash(git:*)")
        assert not deny_covers_allow("Bash(rm:*)", "Bash(git:*)")
        assert not deny_covers_allow("Edit", "Bash(git:*)")

    def test_command_prefix_needs_a_word_boundary(self) -> None:
        """`Bash(rm:*)` is `rm` followed by a space: it does not cover `rmdir`."""
        assert not deny_covers_allow("Bash(rm:*)", "Bash(rmdir:*)")
        assert not deny_covers_allow("Bash(git:*)", "Bash(gitk)")
        assert not deny_covers_allow("Bash(ls:*)", "Bash(lsof -i)")
        assert not deny_covers_allow("Bash(ls *)", "Bash(lsof -i)")
        # The command alone and with arguments is covered.
        assert deny_covers_allow("Bash(rm *)", "Bash(rm)")
        assert deny_covers_allow("Bash(rm:*)", "Bash(rm -rf build)")
        # A wildcard with no space is a plain prefix.
        assert deny_covers_allow("Bash(ls*)", "Bash(lsof -i)")

    def test_similarly_named_command_is_not_a_contradiction(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path, {"permissions": {"allow": ["Bash(rmdir:*)"], "deny": ["Bash(rm:*)"]}}
        )
        assert _hooks_diags(p, self.RULE) == []

    def test_flags_exact_overlap(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash(rm:*)"], "deny": ["Bash(rm:*)"]}})
        d = _hooks_diags(p, self.RULE)
        assert len(d) == 1 and "Bash(rm:*)" in d[0].message

    def test_flags_broader_deny(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path, {"permissions": {"allow": ["Bash(git commit:*)"], "deny": ["Bash(git:*)"]}}
        )
        assert len(_hooks_diags(p, self.RULE)) == 1

    def test_silent_when_disjoint(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"allow": ["Bash(git:*)"], "deny": ["Bash(rm:*)"]}})
        assert _hooks_diags(p, self.RULE) == []


class TestPermissionPromptDisabled:
    RULE = "hooks/permission-prompt-disabled"

    def test_flags_bypass(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"permissions": {"defaultMode": "bypassPermissions"}})
        d = _hooks_diags(p, self.RULE)
        assert len(d) == 1 and "bypassPermissions" in d[0].message

    def test_flags_all_mcp(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {"enableAllProjectMcpServers": True})
        assert len(_hooks_diags(p, self.RULE)) == 1

    def test_silent_default(self, tmp_path: Path) -> None:
        p = _settings(
            tmp_path,
            {"permissions": {"defaultMode": "default"}, "enableAllProjectMcpServers": False},
        )
        assert _hooks_diags(p, self.RULE) == []


class TestLocalSettingsCommitted:
    RULE = "hooks/local-settings-committed"

    def test_flags_when_present(self, tmp_path: Path) -> None:
        p = _settings(tmp_path, {})
        _settings(
            tmp_path,
            {"permissions": {"allow": ["Bash(git:*)", "Read"]}},
            name="settings.local.json",
        )
        d = _hooks_diags(p, self.RULE)
        assert len(d) == 1 and "2 permissions.allow" in d[0].message

    def test_silent_when_absent(self, tmp_path: Path) -> None:
        assert _hooks_diags(_settings(tmp_path, {}), self.RULE) == []


class TestMcpCrossAssistantDivergence:
    RULE = "mcp/cross-assistant-divergence"

    def _project(self, tmp_path: Path, claude: dict, cursor: dict) -> Path:
        (tmp_path / "CLAUDE.md").write_text("# p")
        p = tmp_path / ".mcp.json"
        p.write_text(json.dumps({"mcpServers": claude}))
        (tmp_path / ".cursor").mkdir()
        (tmp_path / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": cursor}))
        return p

    def test_flags_divergent_args(self, tmp_path: Path) -> None:
        p = self._project(
            tmp_path,
            {
                "fs": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0"],
                }
            },
            {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"]}},
        )
        r = lint_mcp_config(str(p), {self.RULE: "warning"})
        d = [x for x in r.diagnostics if x.rule_id == self.RULE]
        assert len(d) == 1 and "fs" in d[0].message and "Cursor" in d[0].message

    def test_silent_when_identical(self, tmp_path: Path) -> None:
        srv = {"fs": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}
        p = self._project(tmp_path, srv, srv)
        r = lint_mcp_config(str(p), {self.RULE: "warning"})
        assert [x for x in r.diagnostics if x.rule_id == self.RULE] == []

    def test_silent_when_different_servers(self, tmp_path: Path) -> None:
        p = self._project(tmp_path, {"a": {"command": "x"}}, {"b": {"command": "y"}})
        r = lint_mcp_config(str(p), {self.RULE: "warning"})
        assert [x for x in r.diagnostics if x.rule_id == self.RULE] == []


class TestSettingsFileThatIsNotAnObject:
    """Valid JSON whose top level is not an object must not crash the scan."""

    def test_top_level_list_is_a_parse_error_not_a_traceback(self, tmp_path: Path) -> None:
        from harness_eval.inspection.parsers import parse_hooks

        p = tmp_path / "settings.json"
        p.write_text("[]", encoding="utf-8")
        parsed = parse_hooks(str(p))
        assert parsed.hooks == []
        assert parsed.parse_errors and "not a JSON object" in parsed.parse_errors[0]

    def test_scan_of_a_setup_with_such_a_file_completes(self, tmp_path: Path) -> None:
        from click.testing import CliRunner

        from harness_eval.cli import cli

        claude = tmp_path / ".claude"
        claude.mkdir()
        (claude / "settings.json").write_text('["not", "an", "object"]', encoding="utf-8")
        for command in ("harness-lint", "harness-security", "harness-autonomy", "harness-gate"):
            result = CliRunner().invoke(cli, [command, str(tmp_path)])
            assert result.exception is None or isinstance(result.exception, SystemExit), command
            assert "Traceback" not in result.output, command
