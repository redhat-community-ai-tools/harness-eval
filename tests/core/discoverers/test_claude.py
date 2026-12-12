"""Tests for core/discoverers/claude module."""

from __future__ import annotations

from pathlib import Path


class TestMcpConfigDedup:
    """Bug #5: MCP config dedup used unresolved paths."""

    def test_dedup_with_resolved_paths(self, tmp_path: Path) -> None:
        from harness_eval.core.discoverers.claude import ClaudeCodeDiscoverer

        mcp_file = tmp_path / ".mcp.json"
        mcp_file.write_text('{"mcpServers": {"test": {"command": "echo"}}}')

        discoverer = ClaudeCodeDiscoverer()
        result = discoverer.discover(tmp_path)

        mcp_components = [c for c in result if c.component_type.value == "mcp_config"]
        assert len(mcp_components) <= 1


class TestNestedSkillDiscovery:
    def test_nested_skill_md_is_not_a_skill(self, tmp_path):
        from harness_eval.core.discoverers.claude import ClaudeCodeDiscoverer

        (tmp_path / ".claude" / "skills" / "deploy").mkdir(parents=True)
        (tmp_path / ".claude" / "skills" / "deploy" / "SKILL.md").write_text(
            "---\nname: deploy\ndescription: d\n---\nx\n"
        )
        (tmp_path / ".claude" / "skills" / "deploy" / "steps").mkdir()
        (tmp_path / ".claude" / "skills" / "deploy" / "steps" / "SKILL.md").write_text(
            "# reference\n"
        )
        found = [p.as_posix() for p in ClaudeCodeDiscoverer().collect_paths(tmp_path)]
        assert any(p.endswith("deploy/SKILL.md") for p in found)
        assert not any(p.endswith("steps/SKILL.md") for p in found)
