"""Tests for core/setup module - agent and component discovery."""

from __future__ import annotations

from pathlib import Path

from harness_eval.core.setup import discover_setup
from harness_eval.core.types import ComponentType


class TestAgentDiscovery:
    def test_readme_in_agents_dir_is_not_an_agent(self, tmp_path: Path) -> None:
        d = tmp_path / ".claude" / "agents"
        d.mkdir(parents=True)
        (d / "README.md").write_text("# Agents\n")
        (d / "reviewer.md").write_text("---\ndescription: reviews\n---\nbody\n")
        names = {c.name for c in discover_setup("t", str(tmp_path)).by_type(ComponentType.AGENT)}
        assert "reviewer" in names
        assert "README" not in names

    def test_root_agents_dir_requires_frontmatter(self, tmp_path: Path) -> None:
        d = tmp_path / "agents"
        d.mkdir()
        (d / "claude.md").write_text("# Instructions for Claude\n")
        (d / "planner.md").write_text("---\ndescription: plans\n---\nbody\n")
        names = {c.name for c in discover_setup("t", str(tmp_path)).by_type(ComponentType.AGENT)}
        assert names == {"planner"}

    def test_uppercase_docs_in_agents_dir_are_not_agents(self, tmp_path: Path) -> None:
        d = tmp_path / ".claude" / "agents"
        d.mkdir(parents=True)
        (d / "CUSTOMIZATION_NOTES.md").write_text("# notes\n")
        (d / "reviewer.md").write_text("---\ndescription: r\n---\n")
        names = {c.name for c in discover_setup("t", str(tmp_path)).by_type(ComponentType.AGENT)}
        assert names == {"reviewer"}

    def test_copilot_path_instructions_are_not_agents(self, tmp_path: Path) -> None:
        d = tmp_path / "agents"
        d.mkdir()
        (d / "copilot-path-instructions.md").write_text(
            '---\napplyTo: "**/*.md"\n---\nStyle rules.\n'
        )
        (d / "planner.md").write_text("---\ndescription: plans\n---\nbody\n")
        names = {c.name for c in discover_setup("t", str(tmp_path)).by_type(ComponentType.AGENT)}
        assert names == {"planner"}
