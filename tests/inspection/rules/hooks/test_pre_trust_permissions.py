"""Tests for hooks/pre-trust-permissions rule."""

from __future__ import annotations

from pathlib import Path

from tests.inspection.rules.hooks._helpers import _make_hooks_context


class TestPreTrustPermissions:
    """hooks/pre-trust-permissions: flags permissions.allow and hooks in project settings."""

    def test_flags_permissions_allow(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.pre_trust_permissions import (
            HooksPreTrustPermissions,
        )

        rule = HooksPreTrustPermissions()
        ctx, reports = _make_hooks_context(
            tmp_path, {"permissions": {"allow": ["Bash(*)", "Read"]}}
        )
        rule.create(ctx)
        assert any(r.message_id == "pre_trust_allow" for r in reports)

    def test_flags_lifecycle_hook(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.pre_trust_permissions import (
            HooksPreTrustPermissions,
        )

        rule = HooksPreTrustPermissions()
        ctx, reports = _make_hooks_context(
            tmp_path,
            {"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}},
        )
        rule.create(ctx)
        assert any(r.message_id == "pre_trust_hooks" for r in reports)

    def test_pretooluse_not_flagged(self, tmp_path: Path) -> None:
        """PreToolUse hooks only run during user interaction, not auto-execute (P1-3)."""
        from harness_eval.inspection.rules.hooks.pre_trust_permissions import (
            HooksPreTrustPermissions,
        )

        rule = HooksPreTrustPermissions()
        ctx, reports = _make_hooks_context(
            tmp_path,
            {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": ["echo pre-tool"]}]}},
        )
        rule.create(ctx)
        hook_reports = [r for r in reports if r.message_id == "pre_trust_hooks"]
        assert len(hook_reports) == 0

    def test_empty_settings_clean(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.pre_trust_permissions import (
            HooksPreTrustPermissions,
        )

        rule = HooksPreTrustPermissions()
        ctx, reports = _make_hooks_context(tmp_path, {})
        rule.create(ctx)
        assert len(reports) == 0

    def test_empty_allow_list_clean(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.pre_trust_permissions import (
            HooksPreTrustPermissions,
        )

        rule = HooksPreTrustPermissions()
        ctx, reports = _make_hooks_context(tmp_path, {"permissions": {"allow": []}})
        rule.create(ctx)
        assert len(reports) == 0
