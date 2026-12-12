"""Tests for security/credential-file-present rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestExampleEnvFiles:
    def test_example_env_files_are_not_secrets(self, tmp_path: Path) -> None:
        d = tmp_path / ".claude" / "skills" / "infra"
        (d / "assets").mkdir(parents=True)
        (d / "SKILL.md").write_text("---\nname: infra\ndescription: d\n---\nbody\n")
        (d / "assets" / ".env.queue.example").write_text("KEY=\n")
        (d / "assets" / ".env.local").write_text("KEY=1\n")
        result = lint(str(d), {"security/credential-file-present": "error"})
        diags = _diags(result, "security/credential-file-present")
        assert len(diags) == 1
        assert ".env.local" in diags[0].message
