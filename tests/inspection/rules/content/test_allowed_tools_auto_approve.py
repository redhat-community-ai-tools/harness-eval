"""Tests for content/allowed-tools-auto-approve rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import inspect_setup, lint
from harness_eval.inspection.types import Severity


def _diags(result, rule_id: str):
    return [d for d in result.diagnostics if d.rule_id == rule_id]


class TestAllowedToolsAutoApprove:
    """content/allowed-tools-auto-approve: flags auto-approved dangerous tools."""

    def test_flags_bash(self, tmp_path: Path) -> None:

        skill_dir = tmp_path / "skills" / "risky"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text(
            "---\nname: risky\ndescription: Risky skill\n"
            "allowed-tools:\n  - Bash\n  - Read\n---\n\nDo stuff."
        )
        result = lint(str(skill_dir))
        bash_findings = [
            d
            for d in result.diagnostics
            if d.rule_id == "content/allowed-tools-auto-approve" and "Bash" in d.message
        ]
        assert len(bash_findings) >= 1

    def test_flags_write(self, tmp_path: Path) -> None:

        skill_dir = tmp_path / "skills" / "writer"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text(
            "---\nname: writer\ndescription: Writer skill\n"
            "allowed-tools:\n  - Write\n---\n\nDo stuff."
        )
        result = lint(str(skill_dir))
        write_findings = [
            d
            for d in result.diagnostics
            if d.rule_id == "content/allowed-tools-auto-approve" and "Write" in d.message
        ]
        assert len(write_findings) >= 1

    def test_read_only_no_flag(self, tmp_path: Path) -> None:
        skill_dir = tmp_path / "skills" / "safe"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text(
            "---\nname: safe\ndescription: Safe skill\nallowed-tools:\n  - Read\n---\n\nDo stuff."
        )
        result = lint(str(skill_dir))
        auto_findings = [
            d for d in result.diagnostics if d.rule_id == "content/allowed-tools-auto-approve"
        ]
        assert len(auto_findings) == 0

    def test_flags_bash_with_args(self, tmp_path: Path) -> None:
        skill_dir = tmp_path / "skills" / "scripted"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text(
            "---\nname: scripted\ndescription: Scripted skill\n"
            "allowed-tools:\n  - Bash(npm run build)\n---\n\nDo stuff."
        )
        result = lint(str(skill_dir))
        bash_findings = [
            d
            for d in result.diagnostics
            if d.rule_id == "content/allowed-tools-auto-approve" and "Bash" in d.message
        ]
        assert len(bash_findings) >= 1

    def test_strict_preset_both_error(self, tmp_path: Path) -> None:
        """Under strict preset, Bash and Write both emit ERROR, not inverted (P0-1)."""
        from harness_eval.config.presets import STRICT
        from harness_eval.core.setup import discover_setup

        (tmp_path / "CLAUDE.md").write_text("# Test")
        skill_dir = tmp_path / "skills" / "mixed"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: mixed\ndescription: Mixed risk skill\n"
            "allowed-tools:\n  - Bash\n  - Write\n---\n\nDo stuff."
        )
        setup = discover_setup(name="test", path=str(tmp_path))
        results = inspect_setup(setup, STRICT)
        all_diags = [d for r in results for d in r.diagnostics]
        auto_findings = [d for d in all_diags if d.rule_id == "content/allowed-tools-auto-approve"]
        assert len(auto_findings) == 2
        for f in auto_findings:
            assert f.severity == Severity.ERROR

    def test_no_allowed_tools_no_flag(self, tmp_path: Path) -> None:
        skill_dir = tmp_path / "skills" / "normal"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text("---\nname: normal\ndescription: Normal skill\n---\n\nDo stuff.")
        result = lint(str(skill_dir))
        auto_findings = [
            d for d in result.diagnostics if d.rule_id == "content/allowed-tools-auto-approve"
        ]
        assert len(auto_findings) == 0

    def test_scoped_shell_in_allowed_tools_is_not_unrestricted(self, tmp_path: Path) -> None:
        d = tmp_path / ".claude" / "skills" / "s"
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(
            "---\nname: s\ndescription: d\n"
            "allowed-tools: [Bash(npx sequant worktree:*), Bash(curl *), Bash(python:*)]\n---\n"
        )
        result = lint(str(d), {"content/allowed-tools-auto-approve": "warning"})
        high = [
            x
            for x in _diags(result, "content/allowed-tools-auto-approve")
            if "shell execution" in x.message
        ]
        assert [x.data["tools"] for x in high] == ["Bash(python:*)"]
