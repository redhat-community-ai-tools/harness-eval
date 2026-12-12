"""Tests for hooks/env-leakage rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint_hooks
from tests.inspection.rules.hooks._helpers import _make_hook_settings


class TestHooksEnvLeakage:
    def test_echo_env_var_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "echo $SECRET_KEY")
        result = lint_hooks(path, {"hooks/env-leakage": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/env-leakage"]
        assert len(diags) == 1

    def test_printenv_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "printenv")
        result = lint_hooks(path, {"hooks/env-leakage": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/env-leakage"]
        assert len(diags) == 1

    def test_env_grep_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "env | grep API_KEY")
        result = lint_hooks(path, {"hooks/env-leakage": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/env-leakage"]
        assert len(diags) == 1

    def test_clean_hook_no_findings(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "echo done")
        result = lint_hooks(path, {"hooks/env-leakage": "warning"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/env-leakage"]
        assert len(diags) == 0
