"""Tests for content/description-length rule."""

from __future__ import annotations

from pathlib import Path

from harness_eval.inspection.engine import lint


class TestDescriptionLength:
    """content/description-length: flags overly long descriptions."""

    def test_flags_long_description(self, tmp_path: Path) -> None:
        skill_dir = tmp_path / "skills" / "verbose"
        skill_dir.mkdir(parents=True)
        long_desc = "This is a very detailed description. " * 20
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text(f"---\nname: verbose\ndescription: {long_desc}\n---\n\nBody.")
        result = lint(str(skill_dir))
        desc_findings = [d for d in result.diagnostics if d.rule_id == "content/description-length"]
        assert len(desc_findings) >= 1

    def test_short_description_clean(self, tmp_path: Path) -> None:
        skill_dir = tmp_path / "skills" / "concise"
        skill_dir.mkdir(parents=True)
        skill_md = skill_dir / "SKILL.md"
        skill_md.write_text("---\nname: concise\ndescription: Run tests\n---\n\nBody.")
        result = lint(str(skill_dir))
        desc_findings = [d for d in result.diagnostics if d.rule_id == "content/description-length"]
        assert len(desc_findings) == 0

    def test_boundary_at_100_tokens_clean(self, tmp_path: Path) -> None:
        """A description at exactly 100 tokens should NOT fire."""
        from harness_eval.utils.tokens import count_tokens

        word = "word "
        desc = word
        while count_tokens(desc) < 100:
            desc += word
        while count_tokens(desc) > 100:
            desc = desc[: -len(word)]

        skill_dir = tmp_path / "skills" / "boundary"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            f"---\nname: boundary\ndescription: {desc}\n---\n\nBody."
        )
        result = lint(str(skill_dir))
        desc_findings = [d for d in result.diagnostics if d.rule_id == "content/description-length"]
        assert len(desc_findings) == 0
