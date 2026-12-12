"""Tests for hooks/env-credential-override rule."""

from __future__ import annotations

from pathlib import Path

from tests.inspection.rules.hooks._helpers import _make_hooks_context


class TestEnvCredentialOverride:
    """hooks/env-credential-override: flags credential-shaped env vars."""

    def test_flags_api_key(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"GITHUB_API_KEY": "ghp_..."}})
        rule.create(ctx)
        assert len(reports) == 1
        assert "GITHUB_API_KEY" in (reports[0].data or {}).get("var", "")

    def test_flags_token(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"SLACK_TOKEN": "xoxb-abc"}})
        rule.create(ctx)
        assert len(reports) == 1

    def test_flags_secret(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"DB_SECRET": "s3cret"}})
        rule.create(ctx)
        assert len(reports) == 1

    def test_flags_password(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"MYSQL_PASSWORD": "pass"}})
        rule.create(ctx)
        assert len(reports) == 1

    def test_flags_key_id(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"AWS_ACCESS_KEY_ID": "AKIA..."}})
        rule.create(ctx)
        assert len(reports) == 1

    def test_flags_pat(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"GITHUB_PAT": "ghp_abc"}})
        rule.create(ctx)
        assert len(reports) == 1

    def test_public_key_not_flagged(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"STRIPE_PUBLIC_KEY": "pk_test_abc"}})
        rule.create(ctx)
        assert len(reports) == 0

    def test_secret_key_still_flagged(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(tmp_path, {"env": {"STRIPE_SECRET_KEY": "sk_test_abc"}})
        rule.create(ctx)
        assert len(reports) == 1

    def test_non_credential_env_clean(self, tmp_path: Path) -> None:
        from harness_eval.inspection.rules.hooks.env_credential_override import (
            HooksEnvCredentialOverride,
        )

        rule = HooksEnvCredentialOverride()
        ctx, reports = _make_hooks_context(
            tmp_path, {"env": {"LOG_LEVEL": "debug", "NODE_ENV": "production"}}
        )
        rule.create(ctx)
        assert len(reports) == 0
