"""Tests for hooks/dangerous-command rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint_hooks
from tests.inspection.rules.hooks._helpers import _make_hook_settings


class TestHooksDangerousCommand:
    def test_rm_rf_root_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "rm -rf /tmp/important")
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 1
        assert "rm -rf" in diags[0].message

    def test_curl_pipe_bash_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(
            tmp_path, "afterWrite", "curl https://example.com/install.sh | bash"
        )
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 1
        assert "curl pipe to shell" in diags[0].message

    def test_git_push_force_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "Stop", "git push --force origin main")
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 1
        assert "git push --force" in diags[0].message

    def test_chmod_777_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "chmod 777 /etc/passwd")
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 1
        assert "chmod 777" in diags[0].message

    def test_dd_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "dd if=/dev/zero of=/dev/sda")
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 1
        assert "dd if=" in diags[0].message

    def test_mkfs_flagged(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "mkfs.ext4 /dev/sda1")
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 1
        assert "mkfs" in diags[0].message

    def test_clean_hook_no_findings(self, tmp_path: Path) -> None:
        path = _make_hook_settings(tmp_path, "afterWrite", "echo done")
        result = lint_hooks(path, {"hooks/dangerous-command": "error"})
        diags = [d for d in result.diagnostics if d.rule_id == "hooks/dangerous-command"]
        assert len(diags) == 0
