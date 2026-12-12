"""Tests for hooks/command-script-exists rule."""

from __future__ import annotations

import json
from pathlib import Path

from harness_eval.inspection.engine import lint_hooks
from tests.inspection.rules.hooks._helpers import _settings

CHECK = "${CLAUDE_PROJECT_DIR:-.}/.claude/hooks/check.py"


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestHookScriptPaths:
    def test_default_value_expansion_and_args(self, tmp_path: Path) -> None:
        (tmp_path / ".git").mkdir()  # anchor the project root inside tmp_path
        (tmp_path / ".claude" / "hooks").mkdir(parents=True)
        (tmp_path / ".claude" / "hooks" / "check.py").write_text("")
        (tmp_path / "scripts").mkdir()
        (tmp_path / "scripts" / "standup.sh").write_text("")
        path = _settings(
            tmp_path,
            {
                "hooks": {
                    "Stop": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "python " + CHECK,
                                }
                            ]
                        },
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": './scripts/standup.sh standup && echo "done"',
                                }
                            ]
                        },
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "node $HOME/.claude/hooks/dist/x.mjs",
                                }
                            ]
                        },
                    ]
                }
            },
        )
        result = lint_hooks(
            path,
            {"hooks/command-script-exists": "error"},
            scan_state={"project_root": str(tmp_path)},
        )
        assert _diags(result, "hooks/command-script-exists") == []

    def test_missing_project_script_still_flagged(self, tmp_path: Path) -> None:
        path = _settings(
            tmp_path,
            {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "./scripts/gone.sh"}]}]}},
        )
        result = lint_hooks(
            path,
            {"hooks/command-script-exists": "error"},
            scan_state={"project_root": str(tmp_path)},
        )
        assert len(_diags(result, "hooks/command-script-exists")) == 1


class TestCursorHookScript:
    def test_cursor_hook_script_relative_to_hooks_file(self, tmp_path: Path) -> None:
        d = tmp_path / ".cursor"
        (d / "hooks").mkdir(parents=True)
        (d / "hooks" / "run.sh").write_text("")
        p = d / "hooks.json"
        p.write_text(
            json.dumps(
                {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "./hooks/run.sh"}]}]}}
            )
        )
        result = lint_hooks(
            str(p),
            {"hooks/command-script-exists": "error"},
            scan_state={"project_root": str(tmp_path)},
        )
        assert _diags(result, "hooks/command-script-exists") == []


class TestScriptPathParsing:
    def test_hook_script_path_strips_shell_separator(self):
        from harness_eval.inspection.rules.hooks.command_script_exists import script_paths

        assert script_paths("if [ -f x ]; then $CLAUDE_PROJECT_DIR/scripts/preflight.sh; fi") == [
            "$CLAUDE_PROJECT_DIR/scripts/preflight.sh"
        ]

    def test_hook_script_ignores_globs_substitutions_and_build_outputs(self):
        from harness_eval.inspection.rules.hooks.command_script_exists import script_paths

        cmd = "grep -q '*.py' && RESULT=$(scripts/check.sh) && ./dist/hook.js && ./node_modules/x"
        assert script_paths(cmd) == []
        assert script_paths("./scripts/real.sh") == ["./scripts/real.sh"]

    def test_hook_script_skips_variable_in_relative_path(self):
        from harness_eval.inspection.rules.hooks.command_script_exists import script_paths

        assert script_paths("./$PKG/hook.sh") == []
        assert script_paths("$CLAUDE_PROJECT_DIR/scripts/x.sh") == [
            "$CLAUDE_PROJECT_DIR/scripts/x.sh"
        ]
