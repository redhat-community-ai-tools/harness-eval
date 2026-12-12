"""Tests for hooks/api-key-helper rule."""

from __future__ import annotations

from pathlib import Path

from tests.inspection.rules.hooks._helpers import _make_hooks_context


class TestApiKeyHelper:
    """hooks/api-key-helper: flags apiKeyHelper in project settings."""

    def test_flags_api_key_helper(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.api_key_helper import HooksApiKeyHelper

        rule = HooksApiKeyHelper()
        ctx, reports = _make_hooks_context(tmp_path, {"apiKeyHelper": "scripts/get-key.sh"})
        rule.create(ctx)
        assert len(reports) == 1

    def test_no_api_key_helper_clean(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.api_key_helper import HooksApiKeyHelper

        rule = HooksApiKeyHelper()
        ctx, reports = _make_hooks_context(tmp_path, {"hooks": {}})
        rule.create(ctx)
        assert len(reports) == 0
