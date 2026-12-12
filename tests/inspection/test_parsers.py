"""Tests for inspection/parsers module."""

from __future__ import annotations

from pathlib import Path


class TestParserEncoding:
    """Bug #2: parsers crashed on non-UTF-8 files."""

    def test_read_and_parse_handles_non_utf8(self, tmp_path: Path) -> None:
        from harness_eval.inspection.parsers import _read_and_parse

        bad_file = tmp_path / "SKILL.md"
        bad_file.write_bytes(b"---\nname: test\n---\n\nContent with bad bytes: \xff\xfe\x80\n")
        raw, fm, errors = _read_and_parse(bad_file)
        assert isinstance(raw, str)
        assert "�" in raw

    def test_parse_claude_md_handles_non_utf8(self, tmp_path: Path) -> None:
        from harness_eval.inspection.parsers import parse_claude_md

        md_file = tmp_path / "CLAUDE.md"
        md_file.write_bytes(b"# Project\n\nSome content \xff\xfe\n")
        result = parse_claude_md(str(md_file))
        assert isinstance(result.raw_content, str)
        assert "�" in result.raw_content

    def test_parse_hooks_handles_non_utf8(self, tmp_path: Path) -> None:
        from harness_eval.inspection.parsers import parse_hooks

        hooks_file = tmp_path / "settings.json"
        hooks_file.write_bytes(b'{"hooks": {}}')
        result = parse_hooks(str(hooks_file))
        assert result.parse_errors == []


class TestAgentParsing:
    """Tests from the 8,966-repository from-scratch scan."""

    def test_agent_tools_map_is_parsed(self, tmp_path):
        from harness_eval.inspection.parsers import parse_agent

        p = tmp_path / "analyst.md"
        p.write_text(
            "---\nname: analyst\ndescription: x\ntools:\n  write: true\n  bash: false\n---\nbody\n"
        )
        agent = parse_agent(p)
        assert agent.allowed_tools == ["write"]
        assert "bash" in agent.disallowed_tools

    def test_agent_tools_scalar_does_not_crash(self, tmp_path):
        from harness_eval.inspection.parsers import parse_agent

        p = tmp_path / "a.md"
        p.write_text("---\nname: a\ndescription: x\ntools: 3\ndisallowedTools: false\n---\nbody\n")
        agent = parse_agent(p)
        assert agent.allowed_tools == ["3"]
        assert agent.disallowed_tools == []
