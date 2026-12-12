"""Tests for inspection/fixer module."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.types import (
    Finding,
    FixSuggestion,
    Location,
    RuleCategory,
    Severity,
)


class TestFixerLineEndings:
    """Bug #3: fixer destroyed CRLF line endings."""

    def test_preserves_crlf_line_endings(self, tmp_path: Path) -> None:
        from harness_eval.inspection.fixer import apply_fixes

        target = tmp_path / "SKILL.md"
        target.write_bytes(b"---\r\nname: old-name\r\n---\r\n\r\nContent here.\r\n")

        findings = [
            Finding(
                rule_id="test-rule",
                severity=Severity.WARNING,
                message="test",
                location=Location(file=str(target), start_line=2),
                category=RuleCategory.FRONTMATTER,
                fix=FixSuggestion(description="fix name", replacement="name: new-name"),
            )
        ]

        results = apply_fixes(findings)
        assert len(results) == 1
        assert results[0].fixes_applied == 1

        content = target.read_bytes()
        assert b"\r\n" in content
        assert b"name: new-name\r\n" in content

    def test_preserves_lf_line_endings(self, tmp_path: Path) -> None:
        from harness_eval.inspection.fixer import apply_fixes

        target = tmp_path / "SKILL.md"
        target.write_bytes(b"---\nname: old-name\n---\n\nContent here.\n")

        findings = [
            Finding(
                rule_id="test-rule",
                severity=Severity.WARNING,
                message="test",
                location=Location(file=str(target), start_line=2),
                category=RuleCategory.FRONTMATTER,
                fix=FixSuggestion(description="fix name", replacement="name: new-name"),
            )
        ]

        results = apply_fixes(findings)
        assert len(results) == 1

        content = target.read_bytes()
        assert b"\r\n" not in content
        assert b"name: new-name\n" in content

    def test_fixer_uses_utf8_encoding(self, tmp_path: Path) -> None:
        from harness_eval.inspection.fixer import apply_fixes

        target = tmp_path / "SKILL.md"
        target.write_bytes(b"---\nname: old\n---\n\nContent with \xc3\xa9.\n")

        findings = [
            Finding(
                rule_id="test-rule",
                severity=Severity.WARNING,
                message="test",
                location=Location(file=str(target), start_line=2),
                category=RuleCategory.FRONTMATTER,
                fix=FixSuggestion(description="fix", replacement="name: new"),
            )
        ]

        results = apply_fixes(findings)
        assert len(results) == 1
        content = target.read_text(encoding="utf-8")
        assert "name: new" in content
        assert "é" in content
