"""Tests for core/discoverers/opencode module."""

from __future__ import annotations


class TestOpenCodeDetection:
    def test_agents_md_alone_does_not_detect_opencode(self, tmp_path):
        from harness_eval.core.discoverers.opencode import OpenCodeDiscoverer

        (tmp_path / "AGENTS.md").write_text("# rules\n")
        assert not OpenCodeDiscoverer().detect(tmp_path)
        (tmp_path / ".opencode").mkdir()
        assert OpenCodeDiscoverer().detect(tmp_path)
